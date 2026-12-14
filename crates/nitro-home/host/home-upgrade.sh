#!/usr/bin/env bash
# A parent of homes and every home on it, upgraded in one command on the
# operator's machine (docs/nitro-home.md, "Upgrades"):
#
#   home-upgrade.sh --parent <dir>
#
# The same command brings a new parent up (before its first home-create.sh)
# and upgrades it after: the engine and the image are kept when unchanged,
# each home is deployed again (the same PCR0 when nothing changed, a
# graceful restart of a few seconds), and a home's data is never touched (a deploy is a graceful restart onto a new image,
# its disk and bucket kept, back onto the image before by itself on
# failure: home-deploy.sh).
#
# <dir>/homes.json (home-create.sh's) names, for a parent whose homes run
# computers (`env` holding HOME_ENGINE=bridge), also `engine`
# ({memory_mib_max, vms_max}: what of the parent's sandbox pool its
# computers may take, the homes' own share left out) and `computers`
# ({name, fragment: [<fragment tree>, <git ref>]}: the computer image, built
# from that tree's images/hermes at that ref). Then:
#
#  1. the parent's engine (parent-engine.sh): sandcastle at the commit the
#     homes' bridge is built from (home-build.sh's BRIDGE_SHA), so the
#     engine, its guest and the bridge speak one session; restarted only
#     when it changed, its running computers adopted;
#  2. the computer image: built on the parent's Docker for arm64 (kept per
#     commit), loaded into the engine under the name celld gives it
#     (`celld-image:<sha256>`, its layers and config), and measured there
#     (`POST /v1/images/<ref>/measure`, its NSM document verified here down
#     to AWS's root). <dir>/computers.json then names the image a new
#     computer starts from and the PCR0s the homes pin: this one and the
#     two before, so a computer of the image before still starts;
#  3. each home of the parent (home-create.sh's, its parent <dir>): its
#     confs and release written again (home-confs.sh), then its deploy
#     (home-deploy.sh --home), one home at a time.
#
# Steps 1 and 2 are skipped for a parent whose homes run no computers.
set -euo pipefail
umask 077
here=$(dirname "$(realpath "$0")")
SC=$(realpath "$here/../../..")
say() { echo "home-upgrade: $*" >&2; }
[ "${1:-}" = "--parent" ] || { say "usage: home-upgrade.sh --parent <dir>"; exit 2; }
pdir=$(realpath "${2:?usage: home-upgrade.sh --parent <dir>}")
P=$pdir/homes.json
K=$pdir/computers.json
homes=${NITRO_HOMES:-$HOME/.cache/nitro-real/homes}
[ -s "$P" ] || { say "$P: the parent's homes.json"; exit 2; }
get() { python3 -I -c 'import json,sys; v=json.load(open(sys.argv[1])); [v := v[k] for k in sys.argv[2:]]; print(v if isinstance(v,str) else json.dumps(v))' "$P" "$@"; }
read -r pconf host < <(python3 -I -c 'import json,sys; print(*json.load(open(sys.argv[1]))["ssh"])' "$P")
S="-F $pconf"
mkdir -p "$HOME/.cache/nitro-real/locks"
exec 8> "$HOME/.cache/nitro-real/locks/$host.upgrade.lock"
flock -n 8 || { say "another upgrade of $host runs"; exit 1; }
t0=$(date +%s)
# each home's deploy pins its KMS key to the new image's PCR0
# (pin-pcr0.sh), which takes the operator's AWS session: asked for before
# the engine and the image take minutes, when a home is to be deployed
mine=0
for h in "$homes"/*/; do
    if [ -e "$h/created" ] && [ "$(cat "$h/parent-dir" 2>/dev/null)" = "$pdir" ]; then mine=$((mine + 1)); fi
done
if [ "$mine" -gt 0 ]; then
    aws --profile "${AWS_PROFILE:-finite}" sts get-caller-identity --query Account --output text > /dev/null || { say "no AWS session (aws login): each home's deploy pins its KMS key"; exit 1; }
fi
engine=$(python3 -I -c 'import json,sys; print("bridge" if "HOME_ENGINE=bridge" in json.load(open(sys.argv[1]))["env"] else "none")' "$P")

if [ "$engine" = bridge ]; then
    # 1. the engine, at the bridge's commit
    repo=$(sed -n 's/^BRIDGE_REPO=//p' "$here/home-build.sh")
    sha=$(sed -n 's/^BRIDGE_SHA=//p' "$here/home-build.sh")
    say "1. the engine: sandcastle $sha"
    ssh $S "$host" 'mkdir -p ~/engine'
    scp $S -q "$here/parent-engine.sh" "$host:engine/parent-engine.sh"
    ssh $S "$host" "bash ~/engine/parent-engine.sh $repo $sha $(get engine memory_mib_max) $(get engine vms_max)"

    # 2. the computer image
    image=$(get computers name)
    read -r tree ref < <(python3 -I -c 'import json,sys; print(*json.load(open(sys.argv[1]))["computers"]["fragment"])' "$P")
    fsha=$(git -C "$tree" rev-parse --verify "$ref^{commit}")
    say "2. the computer image $image: fragment $fsha"
    if ! ssh $S "$host" "test -s ~/engine/images/$fsha.key"; then
        ssh $S "$host" "rm -rf ~/engine/fragment-src && mkdir -p ~/engine/fragment-src ~/engine/images"
        git -C "$tree" archive "$fsha" | ssh $S "$host" 'tar -x -C ~/engine/fragment-src'
        ssh $S "$host" "cd ~/engine/fragment-src && sudo DOCKER_BUILDKIT=1 docker build -q --platform linux/arm64 -f images/hermes/Dockerfile -t fragment-hermes:$fsha . > /dev/null 2> ~/engine/images/$fsha.log" \
            || { ssh $S "$host" "tail -n 20 ~/engine/images/$fsha.log" >&2; say "the image's build"; exit 1; }
        # celld's name for it: the SHA-256 of its layers and config, as
        # `docker image inspect` prints them (celld's deploy.rs)
        ssh $S "$host" "sudo docker image inspect --format '{{json .RootFS.Layers}}{{json .Config}}' fragment-hermes:$fsha | tr -d '\n' | sha256sum | cut -d' ' -f1 > ~/engine/images/$fsha.key"
    fi
    key=$(ssh $S "$host" "cat ~/engine/images/$fsha.key")
    [[ "$key" =~ ^[0-9a-f]{64}$ ]] || { say "the image's key: $key"; exit 1; }
    ref_enc="celld-image%3A$key"
    E="curl -sS --unix-socket /var/lib/sandcastle-engine/engine.sock"
    if [ "$(ssh $S "$host" "$E -o /dev/null -w '%{http_code}' http://engine/v1/images/$ref_enc")" != 200 ]; then
        say "   loading it into the engine (its measured root is built there)"
        ssh $S "$host" "set -e; sudo docker tag fragment-hermes:$fsha celld-image:$key; t=\$(mktemp -p ~/engine image-XXXXXX.tar); trap 'rm -f \$t' EXIT; sudo docker save celld-image:$key | cat > \$t; \
            code=\$($E -X POST -H 'Content-Type: application/x-tar' -T \$t 'http://engine/v1/images/load?reference=$ref_enc' -o ~/engine/images/$fsha.load.json -w '%{http_code}'); \
            case \"\$code\" in 2??) ;; *) false ;; esac || { echo \"load: \$code \$(head -c 400 ~/engine/images/$fsha.load.json)\" >&2; exit 1; }"
    fi
    pcr0=$(ssh $S "$host" "$E http://engine/v1/images/$ref_enc" | python3 -I -c 'import json,sys; print(json.load(sys.stdin).get("pcr0") or "")')
    if [ -z "$pcr0" ]; then
        say "   measuring it"
        nonce=$(head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n')
        work=$(mktemp -d)
        ssh $S "$host" "$E -X POST -H 'Content-Type: application/json' --data-binary '{\"nonce\": \"$nonce\"}' http://engine/v1/images/$ref_enc/measure" > "$work/measure.json"
        python3 -I -c 'import json,sys; sys.stdout.buffer.write(bytes.fromhex(json.load(open(sys.argv[1]))["document"]))' "$work/measure.json" > "$work/doc" \
            || { say "the measure: $(head -c 400 "$work/measure.json")"; exit 1; }
        pcr0=$("$SC/target/release/nitro-verify" --document "$work/doc" --nonce "$nonce" | python3 -I -c 'import json,sys; d=json.load(sys.stdin); assert d["verified"] is True; print(d["pcrs"]["0"])')
        claimed=$(python3 -I -c 'import json,sys; print(json.load(open(sys.argv[1]))["pcr0"])' "$work/measure.json")
        [ "$pcr0" = "$claimed" ] || { say "the engine said PCR0 $claimed, its document $pcr0"; exit 1; }
        rm -rf "$work"
    fi
    [[ "$pcr0" =~ ^[0-9a-f]{96}$ ]] || { say "the image's PCR0: $pcr0"; exit 1; }
    python3 -I - "$K" "$image" "$key" "$fsha" "$pcr0" > "$K.new" <<'PY'
import json, os, sys, time
k, image, key, fsha, pcr0 = sys.argv[1:6]
before = json.load(open(k))["pins"] if os.path.exists(k) else []
pin = {"image": f"{image} fragment {fsha[:12]}", "measured": time.strftime("%Y-%m-%dT%H:%MZ", time.gmtime()), "pcr0": pcr0}
pins = [pin] + [p for p in before if p["pcr0"] != pcr0][:2]
if before and before[0]["pcr0"] == pcr0:
    pins[0] = before[0]
print(json.dumps({"image": image, "images": {image: {"image": f"celld-image:{key}"}}, "pins": pins}, indent=1))
PY
    mv "$K.new" "$K"
    say "   $image: celld-image:$key, PCR0 ${pcr0:0:16}…"
fi

# 3. each home of the parent, one at a time
door=$(python3 -I -c 'import json,sys; print(*json.load(open(sys.argv[1]))["door"])' "$P")
n=0
for h in "$homes"/*/; do
    name=$(basename "$h")
    [ -e "$h/created" ] && [ "$(cat "$h/parent-dir" 2>/dev/null)" = "$pdir" ] || continue
    say "3. $name"
    "$here/home-confs.sh" "$name" --parent "$pdir"
    NITRO_HOME_DIR=$h "$here/home-deploy.sh" --home "$name" --door $door
    n=$((n + 1))
done
say "done: the engine$([ "$engine" = bridge ] || echo " (none)"), $n home(s), in $(( $(date +%s) - t0 )) s"
