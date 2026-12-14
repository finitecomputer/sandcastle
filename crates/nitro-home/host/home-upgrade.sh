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
#     two before, each verified here under the engine installed now
#     (<dir>/measured.json), so a computer of the image before still starts;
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
        # (kept only once whole: an inspect that failed or said nothing
        # writes no key, so the next run asks again)
        ssh $S "$host" "set -euo pipefail; out=\$(sudo docker image inspect --format '{{json .RootFS.Layers}}{{json .Config}}' fragment-hermes:$fsha); [ -n \"\$out\" ]; \
            printf '%s\n' \"\$out\" | tr -d '\n' | sha256sum | cut -d' ' -f1 > ~/engine/images/$fsha.key.new; mv ~/engine/images/$fsha.key.new ~/engine/images/$fsha.key" \
            || { say "the image's key (docker image inspect)"; exit 1; }
    fi
    key=$(ssh $S "$host" "cat ~/engine/images/$fsha.key")
    # the SHA-256 of nothing is no image's key
    [[ "$key" =~ ^[0-9a-f]{64}$ ]] && [ "$key" != e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855 ] \
        || { say "the image's key: $key (remove ~/engine/images/$fsha.key on the parent)"; exit 1; }
    ref_enc="celld-image%3A$key"
    E="curl -sS --unix-socket /var/lib/sandcastle-engine/engine.sock"
    if [ "$(ssh $S "$host" "$E -o /dev/null -w '%{http_code}' http://engine/v1/images/$ref_enc")" != 200 ]; then
        say "   loading it into the engine (its measured root is built there)"
        ssh $S "$host" "set -e; sudo docker tag fragment-hermes:$fsha celld-image:$key; t=\$(mktemp -p ~/engine image-XXXXXX.tar); trap 'rm -f \$t' EXIT; sudo docker save celld-image:$key | cat > \$t; \
            code=\$($E -X POST -H 'Content-Type: application/x-tar' -T \$t 'http://engine/v1/images/load?reference=$ref_enc' -o ~/engine/images/$fsha.load.json -w '%{http_code}'); \
            case \"\$code\" in 2??) ;; *) false ;; esac || { echo \"load: \$code \$(head -c 400 ~/engine/images/$fsha.load.json)\" >&2; exit 1; }"
    fi
    # A PCR0 is the image measured with the engine's guest, kernel and
    # firmware, so each one pinned is one this machine verified (its NSM
    # document, down to AWS's root) under the engine installed now: kept in
    # <dir>/measured.json by the engine's files' hash, never the engine's
    # own word. A record holds while the engine still claims that PCR0 for
    # the image (one loaded again has a new verity salt, so a new PCR0, and
    # is measured again), and under a new engine each is measured again.
    # An image the engine answers 404 for is pinned no more; any other
    # answer, or none, stops the upgrade with nothing written.
    eid=$(ssh $S "$host" "set -o pipefail; sha256sum /opt/sandcastle/bin/* /opt/sandcastle/lib/* /etc/sandcastle/engine.json | sha256sum | cut -d' ' -f1")
    [[ "$eid" =~ ^[0-9a-f]{64}$ ]] || { say "the engine's files: $eid"; exit 1; }
    M=$pdir/measured.json
    [ -s "$M" ] || echo '{}' > "$M"
    verified() { python3 -I -c 'import json,sys; print(json.load(open(sys.argv[1])).get(sys.argv[2], {}).get(sys.argv[3], ""))' "$M" "$eid" "$1"; }
    held() { # <key>: the PCR0 the engine claims for it ("-" if none said), empty if it holds no such image
        local out code
        out=$(ssh $S "$host" "$E -w '\n%{http_code}' http://engine/v1/images/celld-image%3A$1") \
            || { say "the engine, asked for celld-image:${1:0:12}…: no answer"; return 1; }
        code=${out##*$'\n'}
        case "$code" in
            200) python3 -I -c 'import json,sys; print(json.loads(sys.stdin.read()).get("pcr0") or "-")' <<< "${out%$'\n'*}" ;;
            404) echo ;;
            *) say "the engine, asked for celld-image:${1:0:12}…: $code"; return 1 ;;
        esac
    }
    measure() { # <key>: its PCR0, verified here, then recorded in $M
        local k=$1 nonce work got claimed
        nonce=$(head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n')
        work=$(mktemp -d)
        ssh $S "$host" "$E -X POST -H 'Content-Type: application/json' --data-binary '{\"nonce\": \"$nonce\"}' http://engine/v1/images/celld-image%3A$k/measure" > "$work/measure.json" \
            || { say "the measure of $k"; return 1; }
        python3 -I -c 'import json,sys; sys.stdout.buffer.write(bytes.fromhex(json.load(open(sys.argv[1]))["document"]))' "$work/measure.json" > "$work/doc" \
            || { say "the measure: $(head -c 400 "$work/measure.json")"; return 1; }
        got=$("$SC/target/release/nitro-verify" --document "$work/doc" --nonce "$nonce" | python3 -I -c 'import json,sys; d=json.load(sys.stdin); assert d["verified"] is True; print(d["pcrs"]["0"])') \
            || { say "the measure's document did not verify"; return 1; }
        claimed=$(python3 -I -c 'import json,sys; print(json.load(open(sys.argv[1]))["pcr0"])' "$work/measure.json")
        [ "$got" = "$claimed" ] || { say "the engine said PCR0 $claimed, its document $got"; return 1; }
        [[ "$got" =~ ^[0-9a-f]{96}$ ]] || { say "the image's PCR0: $got"; return 1; }
        rm -rf "$work"
        python3 -I -c '
import json, os, sys
m, eid, key, pcr0 = sys.argv[1:5]
d = json.load(open(m))
d.setdefault(eid, {})[key] = pcr0
open(m + ".new", "w").write(json.dumps(d, indent=1) + "\n")
os.replace(m + ".new", m)' "$M" "$eid" "$k" "$got" || { say "$M"; return 1; }
        echo "$got"
    }
    claim=$(held "$key")
    [ -n "$claim" ] || { say "celld-image:${key:0:12}…: the engine holds it no more"; exit 1; }
    pcr0=$(verified "$key")
    if [ "$pcr0" != "$claim" ]; then
        say "   measuring it"
        pcr0=$(measure "$key")
    fi
    # the images pinned before (their keys), each verified under this
    # engine, or dropped once the engine holds it no more: three pins at
    # most, this image's first. A pin with no key (a file from before keys
    # were kept) can't be measured again: unless it is this image's PCR0,
    # it stops the upgrade, for its operator to give it a key or drop it.
    before=()
    if [ -s "$K" ]; then
        mapfile -t before < <(python3 -I -c 'import json,sys; [print(p.get("key") or "-", p["pcr0"]) for p in json.load(open(sys.argv[1]))["pins"]]' "$K")
    fi
    pins=$(mktemp)
    echo "$key $pcr0" > "$pins"
    for b in "${before[@]}"; do
        bkey=${b% *} bpcr0=${b#* }
        if [ "$bkey" = - ]; then
            [ "$bpcr0" = "$pcr0" ] && continue
            rm -f "$pins"
            say "$K pins PCR0 ${bpcr0:0:16}… with no image key: add its \"key\" (its celld-image tag), or take that pin out, then run this again"
            exit 1
        fi
    done
    for b in "${before[@]}"; do
        [ "$(wc -l < "$pins")" -lt 3 ] || break
        bkey=${b% *}
        if [ "$bkey" = - ] || grep -q "^$bkey " "$pins"; then continue; fi
        bclaim=$(held "$bkey")
        if [ -z "$bclaim" ]; then
            say "   celld-image:${bkey:0:12}…: no longer in the engine, pinned no more"
            continue
        fi
        bp=$(verified "$bkey")
        if [ "$bp" != "$bclaim" ]; then
            say "   celld-image:${bkey:0:12}…: measured again under this engine"
            bp=$(measure "$bkey")
        fi
        echo "$bkey $bp" >> "$pins"
    done
    python3 -I - "$K" "$image" "$key" "$fsha" "$eid" "$pins" > "$K.new" <<'PINS'
import json, os, sys, time
k, image, key, fsha, eid, pinsf = sys.argv[1:7]
before = {p.get("key"): p for p in (json.load(open(k))["pins"] if os.path.exists(k) else [])}
now = time.strftime("%Y-%m-%dT%H:%MZ", time.gmtime())
pins = []
for line in open(pinsf).read().splitlines():
    pkey, pcr0 = line.split(" ")
    was = before.get(pkey)
    label = f"{image} fragment {fsha[:12]}" if pkey == key else was["image"]
    same = was is not None and was.get("pcr0") == pcr0
    pins.append({"image": label, "key": pkey, "measured": was["measured"] if same else now, "pcr0": pcr0})
print(json.dumps({"image": image, "images": {image: {"image": f"celld-image:{key}"}}, "engine": eid, "pins": pins}, indent=1))
PINS
    rm -f "$pins"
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
