#!/bin/bash
# The home's workload (docs/nitro-home.md, "A boot"), run by sandcastle's
# guest as the PID namespace's first process. Each step says "home:
# <step>" on stdout, which the parent's launcher times as it arrives. That
# console is the parent's, so it carries steps and counts alone; every
# other line stays in the home (console.sh).
#
#   1. The clock from the NSM (the hypervisor's signed time; a
#      confidential guest boots at 1970, and every TLS check needs it).
#   2. An attestation document, printed: its PCR0 is what the home's KMS
#      key releases to (docs/nitro-home.md, "The release rule").
#   3. The sealed bundle ($HOME_SEALED) opened: its key from KMS over TLS
#      ended here (nitro-key), its files on a tmpfs, never on a disk.
#   4. The data disk (/dev/vdd) opened: dm-crypt under a key from KMS, its
#      wrapped form in the disk's first block; a new disk gets a new key
#      and a filesystem.
#   5. The home's own secrets made (src/made.rs), none on the operator's
#      machine: two lasting, of the home's own key (KMS's, made at its
#      first boot, kept wrapped beside its bucket's counter), the rest new
#      each boot. Then OpenBao in memory, seeded from the bundle and them:
#      the node's secrets backend, its token for celld minted fresh, its
#      root token revoked.
#   6. macrofiche, the identity door (people's own passkeys), and the
#      front door's certificate check.
#   7. celld: the release deployed to the fleet bucket when it changed,
#      then the node, on loopback.
#   8. Caddy, the front door on 443 (which the parent forwards untouched):
#      TLS ended here, with certificates it gets itself by TLS-ALPN-01, or,
#      for a wildcard home, the one the operator's issuer answers for this
#      home's own key (tls.sh, docs/nitro-issuer.md).
#
# Settings, none secret, from the launcher's conf: HOME_BUCKET (s3://…),
# HOME_REGION, HOME_PLATFORM (the platform's host), HOME_SUFFIX (the
# fragments'), HOME_ENGINE (none, or bridge: the parent's container
# engine through sandcastle-bridge; HOME_EGRESS_TO then names where the
# engine sends this home's computers' egress, its own socket on a parent of
# several homes), and the home's size: HOME_IDLE_EVICT_S
# and HOME_MAX_RESIDENT_CELLS (celld's idle eviction and resident cap).
#
# Any service that exits takes the home down (the parent's service starts
# it again); SIGTERM stops it gracefully: celld first (its last data
# durable in the bucket, its computers kept running for the next start),
# then the rest, the disk closed last.
set -euo pipefail
# The console first: before it, nothing is said, and no program's words
# reach the parent (stderr goes nowhere until the console's file has it;
# if that fails, the console says so in a fixed line). Its file is on a
# tmpfs until the data disk opens (step 4), then on the disk.
exec 2> /dev/null
{ mkdir -p /run/fragment-home &&
    { mountpoint -q /run/fragment-home || mount -t tmpfs -o mode=0700,size=64m tmpfs /run/fragment-home; } &&
    . /opt/fragment-home/console.sh &&
    console_open /run/fragment-home/boot.log; } || { echo "home: failed: its console"; exit 1; }
# ms since t0, set once the clock is (before it, the clock reads 1970)
ms_since() { echo $(( (10#$(date +%s%N) - 10#$1) / 1000000 )); }
die() { say "failed: $*"; exit 1; }
R=/opt/fragment-home/release
S=/run/fragment-home/secrets
STATE=/var/lib/fragment-home
: "${HOME_BUCKET:?}" "${HOME_REGION:?}" "${HOME_PLATFORM:?}" "${HOME_SUFFIX:?}"
HOME_ENGINE=${HOME_ENGINE:-none}
umask 077

say started
say "time $(/usr/local/bin/nitro-key settime)"
t0=$(date +%s%N)
# celld holds a file per resident cell: room for many fragments
ulimit -n 65536
# Nothing secret is written to the root: its upper layer is the plain
# scratch disk on the parent. Secrets and temporary files go to tmpfs
# (/run/fragment-home, mounted above); the home's state (its certificates
# among it) to its encrypted disk.
mkdir -p /var/lib/fragment-home
mountpoint -q /tmp || mount -t tmpfs -o mode=1777,size=1g tmpfs /tmp
mkdir -p /run/fragment-home/celld

# 2. what the parent can check this home is: its document, for its PCR0
nonce=$(head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n')
say "attestation nonce=$nonce document=$(/usr/local/bin/nitro-key attest --nonce "$nonce")"

# 3. the bundle: the image's own (its measured root's), since the guest
# runs this image's start and no environment the parent names
export HOME_SEALED
HOME_SEALED=$(cat /opt/fragment-home/sealed.json)
wrapped=$(/usr/local/bin/nitro-home-guest wrapped)
/usr/local/bin/nitro-key wake --wrapped "$wrapped" --out /run/fragment-home/bundle.key > /run/fragment-home/bundle.json || die "the bundle's key: KMS released nothing (is this image's PCR0 the key policy's?)"
/usr/local/bin/nitro-home-guest open --key-file /run/fragment-home/bundle.key --out "$S" > /dev/null
unset HOME_SEALED wrapped
say "secrets opened"

# 4. the data disk: block 0 holds "nitro-home-disk v1 <wrapped key>",
# the rest is dm-crypt (AES-XTS) under the key KMS releases for it. A disk
# is made once: a blank first block is a new disk, made whole (its
# filesystem, then its header, last), and a disk with a header that opens
# to no filesystem is refused, never made again over what it held (its
# header copied from another disk, its blocks damaged or changed): the
# home stays down, and nothing of it is erased.
DISK=/dev/vdd
header=$(dd if=$DISK bs=4096 count=1 status=none | tr -d '\000')
case "$header" in
    "nitro-home-disk v1 "*)
        /usr/local/bin/nitro-key wake --wrapped "${header#nitro-home-disk v1 }" --out /run/fragment-home/disk.key > /run/fragment-home/disk.json || die "the data disk's key"
        new=0 ;;
    "")
        /usr/local/bin/nitro-key new --out /run/fragment-home/disk.key > /run/fragment-home/disk.json || die "a new data disk's key"
        w=$(sed -n 's/.*"wrapped":"\([^"]*\)".*/\1/p' /run/fragment-home/disk.json)
        [ -n "$w" ] || die "KMS gave no wrapped key for the new disk"
        new=1 ;;
    *) die "the data disk's first block is not a home's" ;;
esac
sectors=$(( $(blockdev --getsz $DISK) - 8 ))
dmsetup create --noudevsync home --table "0 $sectors crypt aes-xts-plain64 $(cat /run/fragment-home/disk.key) 0 $DISK 8"
rm -f /run/fragment-home/disk.key
dmsetup mknodes home
if [ "$new" = 1 ]; then
    mkfs.ext4 -q -E lazy_itable_init=1,lazy_journal_init=1 -L home /dev/mapper/home || die "a new data disk's filesystem"
    # the header last: a disk whose making stopped before it is still
    # blank, and made anew at the next boot
    printf 'nitro-home-disk v1 %s' "$w" | dd of=$DISK bs=4096 count=1 conv=sync,notrunc,fsync status=none || die "a new data disk's header"
elif ! dumpe2fs -h /dev/mapper/home > /dev/null 2>&1; then
    dmsetup remove home 2>/dev/null || true
    die "the data disk opened to no filesystem: refused, nothing on it erased"
fi
mount -o noatime /dev/mapper/home $STATE
mkdir -p $STATE/celld $STATE/macrofiche $STATE/door $STATE/caddy $STATE/log
LOG=$STATE/log
# from here, every line but the console's is on the encrypted disk
console_move $LOG/home.log
say "disk mounted (new=$new)"
# how many accounts the door holds, a count and nothing else: with no
# exec, the only way to see from outside that they came through a change
say "door: $(grep -o '"created_at_s"' $STATE/door/accounts.json 2>/dev/null | wc -l) accounts"

pids=()
# Stops every service, then closes the data disk: succeeds once the disk is
# closed. Nothing may hold a file on it by then, this script's own log
# included.
stop_all() {
    # celld first: its handoff makes the last write durable in the bucket.
    # Its computers outlive it however it stops (CELLD_KEEP_CONTAINERS
    # below), and the next start of this home adopts them; SIGTERM only if
    # the handoff can't be asked for.
    if [ -n "${celld_pid:-}" ]; then
        if curl -sf -m 5 -X POST 'http://127.0.0.1:8081/shutdown?handoff=preserve' > /dev/null; then
            say "celld stopping, its computers kept"
        else
            kill -TERM "$celld_pid" 2>/dev/null || true
        fi
        wait "$celld_pid" 2>/dev/null || true
    fi
    if [ -n "${stats_pid:-}" ]; then
        pkill -TERM -P "$stats_pid" 2>/dev/null || true
        kill -TERM "$stats_pid" 2>/dev/null || true
    fi
    for p in "${pids[@]}"; do kill -TERM "$p" 2>/dev/null || true; done
    [ -z "${bao_pid:-}" ] || kill -TERM "$bao_pid" 2>/dev/null || true
    for p in ${stats_pid:-} "${pids[@]}" ${bao_pid:-}; do wait "$p" 2>/dev/null || true; done
    # what is left (a loop's sleep or download, a service's own child, and
    # theirs): sandcastle's guest starts this script as its PID namespace's
    # first process, and from there `kill -1` reaches every other process
    # in the namespace and nothing outside it; elsewhere (a test's shell),
    # its children alone
    if [ $$ = 1 ]; then
        kill -TERM -1 2>/dev/null || true
        for _ in $(seq 50); do kill -0 -1 2>/dev/null || break; sleep 0.1; done
        kill -KILL -1 2>/dev/null || true
        for _ in $(seq 20); do kill -0 -1 2>/dev/null || break; sleep 0.1; done
    else
        for _ in $(seq 50); do pkill -TERM -P $$ 2>/dev/null || break; sleep 0.1; done
    fi
    console_leave /run/fragment-home/stop.log
    sync
    umount $STATE && dmsetup remove home
}
trap 'say stopping; if stop_all; then say stopped; else say "stopped, its data disk left open (held)"; fi; exit 0' TERM INT

# 5. the home's own secrets, made here, never on the operator's machine
# (src/made.rs): the cell's host secret and the fleet bucket's seal key,
# both of the home's own key, and the boot's own (the door's secret, the
# cell's secret at the door, the code store's key). The home's key is a
# data key KMS made at the home's first boot, released only to its image.
# Its wrapped form is kept beside the bucket's counter (its own IAM user's,
# outside the fleet prefix the bucket's migration copies), and the key
# itself on this disk, so a wake asks nothing more. A new disk takes it
# from beside the counter; with none there, a key is made only while the
# home holds no data: one made again would open nothing the first sealed,
# so a home whose key is gone is refused, nothing made.
[ ! -e "$S/bucket-seal.json" ] || die "the bundle holds a bucket seal made outside the home (a release rendered before the home made its own): refused"
[ -s "$S/bucket-counter.json" ] || die "the bundle holds no bucket-counter.json"
counter_bucket=$(jq -r '.bucket | ltrimstr("s3://") | split("/")[0]' "$S/bucket-counter.json")
counter_region=$(jq -r .region "$S/bucket-counter.json")
counter_name=$(jq -r .name "$S/bucket-counter.json")
case "$counter_name" in */*) kept_in=${counter_name%/*}/ ;; *) kept_in= ;; esac
fleet=${HOME_BUCKET#s3://}
fleet_bucket=${fleet%%/*}
case "$fleet" in */*) fleet_prefix=${fleet#*/}/ ;; *) fleet_prefix= ;; esac
# curl's config line for <who>'s credentials: the counter's own IAM user,
# or the fleet bucket's
s3_user() {
    case "$1" in
        counter) jq -r '"user = \"\(.access_key_id):\(.secret_access_key)\""' "$S/bucket-counter.json" ;;
        fleet) printf 'user = "%s:%s"\n' "$(cat "$S/aws/access-key-id")" "$(cat "$S/aws/secret-access-key")" ;;
    esac
}
# <who> <method> <key> <out> [curl args]: a call on <who>'s bucket (<key>
# may be a query), its credentials given to curl on stdin, never on a
# command line; its HTTP status printed, or 000 when curl itself failed
s3() {
    local who=$1 m=$2 k=$3 o=$4 b r code
    shift 4
    case "$who" in counter) b=$counter_bucket r=$counter_region ;; *) b=$fleet_bucket r=$HOME_REGION ;; esac
    code=$(s3_user "$who" | curl -sS -K - -m 20 --aws-sigv4 "aws:amz:$r:s3" -X "$m" -o "$o" -w '%{http_code}' "$@" "https://$b.s3.$r.amazonaws.com/$k" 2>/dev/null) || code=000
    echo "$code"
}
# <who> <prefix>: 0 when <who>'s bucket holds nothing under <prefix>
s3_empty() {
    local code
    code=$(s3 "$1" GET "?list-type=2&max-keys=1&prefix=${2//\//%2F}" /run/fragment-home/listed)
    [ "$code" = 200 ] || die "the $1 bucket could not be listed ($code)"
    grep -q '<KeyCount>0</KeyCount>' /run/fragment-home/listed
}
key=/run/fragment-home/home.key
wrapped=/run/fragment-home/home-key.wrapped
# 0 when the wrapped key beside the counter is read into $wrapped. One
# missing answers 404, or 403 to a reader that may list only its own
# prefix: either is "none here", for the listing to decide
kept() {
    kept_code=$(s3 counter GET "${kept_in}home-key" $wrapped)
    case "$kept_code" in
        200) return 0 ;;
        403|404) rm -f $wrapped; return 1 ;;
        *) die "the home's key could not be read from beside its bucket's counter ($kept_code)" ;;
    esac
}
# the key KMS releases for the one read, into $key (nitro-key makes its
# file new, never over one)
woken() {
    rm -f $key
    /usr/local/bin/nitro-key wake --wrapped "$(cat $wrapped)" --out $key > /dev/null || die "the home's key: KMS released nothing"
    key_from="its bucket's"
}
if [ -s $STATE/home.key ]; then
    key_from="this disk's"
elif kept; then
    woken
elif ! { s3_empty counter "$kept_in" && s3_empty fleet "$fleet_prefix"; }; then
    # the home holds something: its key, if another start of it kept one
    # since the read above; otherwise none is made over its data
    kept || die "the home's key is not beside its bucket's counter ($kept_code), and the home holds data: refused, no key made"
    woken
else
    /usr/local/bin/nitro-key new --out $key > /run/fragment-home/home-key.json || die "a new home's key"
    jq -r '.wrapped // empty' /run/fragment-home/home-key.json > $wrapped
    [ -s $wrapped ] || die "KMS gave no wrapped key for the home"
    # kept before anything is sealed with it, and never over another
    code=$(s3 counter PUT "${kept_in}home-key" /dev/null -H 'If-None-Match: *' --data-binary @$wrapped)
    case "$code" in
        200) key_from=new ;;
        # another start of this home kept one first: that one
        412) kept || die "the home's key: kept by another start, and not read back ($kept_code)"; woken ;;
        *) die "the home's new key could not be kept beside its bucket's counter ($code)" ;;
    esac
fi
if [ "$key_from" != "this disk's" ]; then
    # whole or not at all: a disk holding part of a key would refuse
    # every wake after
    install -m 600 $key $STATE/home.key.new && sync $STATE/home.key.new && mv -f $STATE/home.key.new $STATE/home.key || die "the home's key could not be kept on its disk"
    rm -f $key /run/fragment-home/home-key.json $wrapped /run/fragment-home/listed
fi
install -m 600 $STATE/home.key /run/fragment-home/home.key
/usr/local/bin/nitro-home-guest made --key-file /run/fragment-home/home.key --out "$S" > /dev/null || die "the home's own secrets"
jq --rawfile h "$S/door-client.sha256" '.clients[0].client_secret_sha256 = $h' $R/door.json > /run/fragment-home/door.json || die "the door's config"
say "secrets made (the home's key: $key_from)"

# OpenBao, in memory: the node's secrets backend (celld reads the Secrets
# Store's bindings from it), seeded at each boot from the bundle and what
# the home made
cat $R/hosts >> /etc/hosts
root=$(head -c 24 /dev/urandom | od -An -tx1 | tr -d ' \n')
BAO_DEV_ROOT_TOKEN_ID=$root /usr/local/bin/bao server -dev -dev-listen-address=127.0.0.1:8200 -dev-no-store-token > $LOG/bao.log 2>&1 3>&- &
bao_pid=$!
export BAO_ADDR=http://127.0.0.1:8200
for _ in $(seq 100); do curl -sf $BAO_ADDR/v1/sys/health > /dev/null && break; sleep 0.1; done
export BAO_TOKEN=$root
for f in "$S"/store/*; do
    /usr/local/bin/bao kv put -mount=secret "$(basename "$f")" value=@"$f" > /dev/null
done
printf 'path "secret/data/*" { capabilities = ["read"] }\n' | /usr/local/bin/bao policy write fragment-cell - > /dev/null
/usr/local/bin/bao token create -policy=fragment-cell -no-default-policy -orphan -period=720h -field=token > /run/fragment-home/celld/openbao.token
/usr/local/bin/bao token revoke -self > /dev/null
unset BAO_TOKEN root
say "openbao seeded ($(ls "$S"/store | wc -l) secrets)"

# 6. the services beside celld
/usr/local/bin/macrofiche serve --config $R/macrofiche.json > $LOG/macrofiche.out 2> $LOG/macrofiche.log 3>&- &
pids+=($!)
/usr/local/bin/fragment-identity-door --config /run/fragment-home/door.json 2> $LOG/door.log 3>&- &
pids+=($!)
/usr/local/bin/nitro-home-guest ask --listen 127.0.0.1:8805 --platform "$HOME_PLATFORM" --suffix "$HOME_SUFFIX" --cell 127.0.0.1:8080 2> $LOG/ask.log 3>&- &
pids+=($!)

# the parent's container engine (sandcastle's, its Nitro backend), over
# vsock: sandcastle-bridge's home half serves the engine's sockets here
# (docs/nitro-home.md, "Computers")
engine=none
case "$HOME_ENGINE" in
    none) ;;
    bridge)
        mkdir -p /run/sandcastle $STATE/sessions
        # each computer is reached over its attested session alone (lane
        # A's PR 6), claimed at its start against the PCR0s pinned in this
        # image (measured: a new computer image's pin is a new home image,
        # since nothing can exec into this home to change a file). Its
        # intercepts reach celld inside the home, over its own egress
        # session: no --intercepts, which would open vsock 5002 to celld's
        # handler, where the parent could call as any computer (the bridge
        # refuses it with --sessions)
        # (on a parent of several homes, --egress-to names this home's own
        # socket there, so the engine sends its computers' egress here alone)
        /usr/local/bin/sandcastle-bridge home --sessions $STATE/sessions --pins /opt/fragment-home/pins ${HOME_EGRESS_TO:+--egress-to "$HOME_EGRESS_TO"} > $LOG/bridge.log 2>&1 3>&- &
        pids+=($!)
        for _ in $(seq 100); do [ -S /run/sandcastle/engine.sock ] && break; sleep 0.05; done
        engine=krun:/run/sandcastle/engine.sock ;;
    *) die "HOME_ENGINE is none or bridge" ;;
esac

# 7. celld: the release deployed when it changed, then the node, on the
# fleet bucket's sealed form (celld#30): every object sealed before it
# leaves the home, the chain's head in a counter outside the bucket, behind
# other credentials. The first boot copies the plain objects into it and
# keeps them (deleting them is the owner's call); later boots find it
# sealed already.
export AWS_ACCESS_KEY_ID AWS_SECRET_ACCESS_KEY
AWS_ACCESS_KEY_ID=$(cat "$S/aws/access-key-id")
AWS_SECRET_ACCESS_KEY=$(cat "$S/aws/secret-access-key")
# its seal: the home's key's, and the counter's place and credentials
jq -n --rawfile k "$S/bucket-seal.key" --slurpfile c "$S/bucket-counter.json" '{key: ($k | rtrimstr("\n")), counter: $c[0]}' > /run/fragment-home/bucket-seal.json || die "the bucket's seal"
export CELLD_BUCKET_SEAL=/run/fragment-home/bucket-seal.json
SEALED=$HOME_BUCKET/sealed
# Once this disk has seen the bucket sealed, a wake skips asking it again
# (its own clients, DNS, TLS and requests: 1 to 6 s of each wake on
# nitro-homes-test). The bucket's mark stays the fact; this disk only
# remembers it saw it, for this bucket, so a new disk asks once.
if [ "$(cat $STATE/bucket-sealed 2>/dev/null || true)" = "$SEALED" ]; then
    say "the bucket sealed (this disk saw it)"
else
    m0=$(date +%s%N)
    # its log names objects, so it stays here; the console gets its counts
    /usr/local/bin/celld seal-bucket migrate --from "$HOME_BUCKET" --to "$SEALED" --region "$HOME_REGION" > $LOG/seal-migrate.log 2>&1 3>&- || die "the bucket's migration (its log is on the home's disk)"
    echo "$SEALED" > $STATE/bucket-sealed
    say "the bucket sealed in $(ms_since "$m0") ms ($(sed -n 's/.*sealed: \([0-9]*\) objects, \([0-9]*\) bytes.*/\1 objects, \2 bytes/p' $LOG/seal-migrate.log | tail -n 1))"
fi
export AWS_REGION=$HOME_REGION CELLD_BUCKET=$SEALED
# A home is one node: nothing to balance (CELLD_REBALANCE_INTERVAL_MS=0),
# and its fleet sample and lease renewals are bucket writes that tell no one
# anything new while it idles. Its fleet is sampled every
# HOME_FLEET_SAMPLE_MS (default 10 min, celld's own 5 s), and its lease lives
# HOME_LEASE_TTL_MS (default 5 min, renewed every third of that; celld's own
# 10 s). A crash costs nothing for it: the next start takes over from its
# own predecessor at once (proved: back in 14 s either way).
# the home's size (its launcher conf, none secret): idle cells evicted
# after HOME_IDLE_EVICT_S (default 300 s, so its memory follows its active
# fragments; `off` keeps every cell it ever touched, celld's own default), at
# most HOME_MAX_RESIDENT_CELLS resident (no cap when unset)
[ "${HOME_IDLE_EVICT_S:-300}" = off ] || export CELLD_IDLE_EVICT_S=${HOME_IDLE_EVICT_S:-300}
[ -z "${HOME_MAX_RESIDENT_CELLS:-}" ] || export CELLD_MAX_RESIDENT_CELLS=$HOME_MAX_RESIDENT_CELLS
release=$(cat $R/release-id)
if [ "$(cat $STATE/deployed 2>/dev/null || true)" != "$release" ]; then
    d0=$(date +%s%N)
    # the Workers the cell's service bindings name (a release of master's
    # cell has its admin and cleaner Workers' configs beside its own), each
    # under its own name first, then the cell, whose pointer moves last: as
    # `celld dev --with` deploys them
    : > $LOG/deploy.log
    for w in admin cleaner; do
        f=$R/cell/wrangler.$w.home.jsonc
        [ -f $f ] || continue
        ( cd $STATE && CELLD_ESBUILD=/usr/local/bin/esbuild CELLD_CONTAINER_ENGINE=$engine /usr/local/bin/celld deploy $f --named --bucket "$SEALED" --region "$HOME_REGION" ) >> $LOG/deploy.log 2>&1 3>&- || die "celld deploy ($w; its log is on the home's disk)"
    done
    ( cd $STATE && CELLD_ESBUILD=/usr/local/bin/esbuild CELLD_CONTAINER_ENGINE=$engine /usr/local/bin/celld deploy $R/cell/wrangler.home.jsonc --bucket "$SEALED" --region "$HOME_REGION" ) >> $LOG/deploy.log 2>&1 3>&- || die "celld deploy (its log is on the home's disk)"
    echo "$release" > $STATE/deployed
    say "deployed $release in $(ms_since "$d0") ms"
fi
CELLD_WATCH=$STATE/celld CELLD_NODE=home CELLD_SECRETS_FILE=$R/celld-secrets.json CELLD_CONTAINER_ENGINE=$engine CELLD_KEEP_CONTAINERS=1 \
CELLD_TRUST_FORWARDED_HEADERS=1 CELLD_DURABILITY=bucket CELLD_SHUTDOWN_TOTAL_MS=40000 \
CELLD_REBALANCE_INTERVAL_MS=0 CELLD_FLEET_SAMPLE_MS=${HOME_FLEET_SAMPLE_MS:-600000} CELLD_TTL_MS=${HOME_LEASE_TTL_MS:-300000} \
CELLD_FACET_MAX_BYTES=20971520 CELLD_DYNAMIC_LOCKDOWN=1 CELLD_MAX_CELL_REQUESTS=512 \
    /usr/local/bin/celld --no-control-plane --listen 127.0.0.1:8080 --internal-listen 127.0.0.1:8081 --region "$HOME_REGION" \
    >> $LOG/celld.log 2>&1 3>&- &
celld_pid=$!
# celld's whole log, the cell's lines among them, stays on the home's
# disk; the parent sees only the counts of its warnings and errors (the
# stats line, step 9)
unset AWS_ACCESS_KEY_ID AWS_SECRET_ACCESS_KEY
# celld answers once it is ready: after a crash, that is once it has taken
# back what the stopped node held, which grows with the home's cells; its
# bound is HOME_CELLD_READY_S (default 600), and the wait says how it goes
ready_max=${HOME_CELLD_READY_S:-600}
w0=$(date +%s)
until curl -sf -m 5 http://127.0.0.1:8080/.well-known/celld/health > /dev/null; do
    waited=$(( $(date +%s) - w0 ))
    [ "$waited" -lt "$ready_max" ] || die "celld never answered its health (${ready_max} s)"
    kill -0 $celld_pid 2>/dev/null || die "celld exited before it answered its health"
    [ $(( waited % 30 )) -ne 29 ] || say "celld not serving yet (${waited} s)"
    sleep 1
done
say "celld serving in $(ms_since "$t0") ms from the clock"

# 8. the front door, last: what it lets in is ready behind it. Its
# certificates, as the release says (`certificate`, docs/nitro-issuer.md):
# Caddy's own, each name's by TLS-ALPN-01 (`acme`, and a release without
# the file), or one for the home's name and its fragments' wildcard, which
# the operator's issuer gets for a key made here (`wildcard`).
certificate=$(cat $R/certificate 2>/dev/null || echo acme)
caddy_run() { XDG_DATA_HOME=$STATE/caddy XDG_CONFIG_HOME=$STATE/caddy exec /usr/local/bin/caddy run --config $R/Caddyfile --adapter caddyfile "$@" > $LOG/caddy.out 2>&1 3>&-; }
case "$certificate" in
acme)
    caddy_run &
    pids+=($!)
    # its ACME account's URI (public: the CAA record names it), once Caddy
    # has registered it, which it does at its first order: the operator
    # names it in the home's CAA record (docs/nitro-home.md, "Certificates
    # and CAA"); its key never leaves this disk
    account=$STATE/caddy/acme/acme-v02.api.letsencrypt.org-directory/users/default/default.json
    for _ in $(seq 300); do [ -s "$account" ] && break; sleep 0.1; done
    acme_account() {
        local uri
        uri=$(jq -r '.location // empty' "$account" 2>/dev/null || true)
        [[ "$uri" =~ ^https://acme-v02\.api\.letsencrypt\.org/acme/acct/[0-9]+$ ]] && say "acme account $uri"
    }
    acme_account || say "acme account: none yet (said once it is)"
    ;;
wildcard)
    # one certificate for the home's name and its fragments' wildcard, for
    # a key of its own, from the operator's issuer (tls.sh says how)
    TLS=$STATE/tls
    tls_names="$HOME_PLATFORM,*.$HOME_SUFFIX"
    [ "$HOME_PLATFORM" = "$HOME_SUFFIX" ] || die "a wildcard home's platform host is its fragments' suffix"
    b=${HOME_BUCKET#s3://}
    [[ "$b" == */* ]] || die "HOME_BUCKET names no prefix of the home's own"
    mailbox_url="https://${b%%/*}.s3.$HOME_REGION.amazonaws.com/${b#*/}/tls"
    . /opt/fragment-home/tls.sh
    tls_ask || die "the certificate's request"
    tls_take || true
    # Caddy once there is a certificate to serve; until then it waits for
    # the issuer's, every service behind it already up
    (
        n=0
        until [ -s $TLS/caddy-tls ]; do
            [ $(( n % 60 )) -ne 0 ] || say "tls: waiting for the issuer's certificate ($(( n * 5 )) s)"
            sleep 5
            n=$(( n + 1 ))
            tls_tick || true
        done
        caddy_run --watch
    ) &
    pids+=($!)
    # a first start (a new home, or one moved from acme) has no certificate
    # until the issuer answers, which the deploy's round does within
    # seconds of the request (home-deploy.sh): its verdict waits for it
    # until HOME_CERT_WAIT_S (default 240) from this boot's clock, so it
    # comes within the switch's 300 s however long the boot took before
    until [ -s $TLS/caddy-tls ] || [ "$(ms_since "$t0")" -ge $(( ${HOME_CERT_WAIT_S:-240} * 1000 )) ]; do sleep 1; done
    ;;
*) die "the release's certificate is acme or wildcard, not $certificate" ;;
esac
for _ in $(seq 600); do curl -s -o /dev/null --resolve "$HOME_PLATFORM:443:127.0.0.1" "https://$HOME_PLATFORM/" && break; sleep 0.1; done
if curl -sf -o /dev/null --resolve "$HOME_PLATFORM:443:127.0.0.1" "https://$HOME_PLATFORM/"; then
    say "serving in $(ms_since "$t0") ms from the clock (TLS here, its certificate valid)"
else
    say "the front door has no valid certificate yet (see its log); serving behind it"
fi

# 9. its numbers, a line a minute on the console (docs/nitro-home.md,
# "Logs and numbers"): counts and sizes alone, never a name, a path or a
# message, so the parent learns the home's health and nothing of anyone's.
# celld's warnings and errors are counted by their event's name, from its
# log since the line before (console.sh's console_events: celld's own event
# names alone, a cell's console lines by their level).
stats_line() {
    local cells version gen isolates mem_total mem_avail load disk_used disk_free rss events refused
    read -r cells version gen isolates < <(curl -s -m 5 http://127.0.0.1:8081/state | jq -r '[(.deployment.cells // {} | length), (.deployment.version // "-"), (.deployment.generation // "-"), (.deployment.isolates // {} | tostring)] | @tsv' 2>/dev/null || echo "- - - -")
    mem_total=$(awk '/^MemTotal:/ {print int($2/1024)}' /proc/meminfo)
    mem_avail=$(awk '/^MemAvailable:/ {print int($2/1024)}' /proc/meminfo)
    load=$(cut -d' ' -f1 /proc/loadavg)
    read -r disk_used disk_free < <(df -m --output=used,avail $STATE | tail -n 1)
    rss=$(awk '/^VmRSS:/ {print int($2/1024)}' /proc/$celld_pid/status 2>/dev/null || echo 0)
    # each WARN and ERROR line since the last minute, counted, from the
    # offset the last line reached, kept in a file: this runs in $(…), whose
    # variables do not outlive it
    events=$(log_since $LOG/celld.log /run/fragment-home/stats-at | console_events /opt/fragment-home/celld-events)
    # the computers whose start the bridge refused, how many alone: an
    # image this home doesn't pin (`refused:`, no computer booted) or one
    # that didn't attest (`refused, destroyed:`)
    refused=$(log_since $LOG/bridge.log /run/fragment-home/bridge-at | grep -cE '^sandcastle-bridge: [^ ]+: refused(, destroyed)?: ' || true)
    jq -cn --argjson cells "${cells:-0}" --arg version "$version" --arg generation "$gen" --argjson isolates "${isolates:-null}" \
        --argjson mem_total "$mem_total" --argjson mem_avail "$mem_avail" --argjson load "$load" \
        --argjson disk_used "$disk_used" --argjson disk_free "$disk_free" --argjson celld_rss "$rss" --argjson events "${events:-{\}}" --argjson refused "${refused:-0}" \
        '{cells: $cells, deployment: {version: $version, generation: $generation}, isolates: $isolates, mem_mib: {total: $mem_total, available: $mem_avail}, load1: $load, data_mib: {used: $disk_used, free: $disk_free}, celld_rss_mib: $celld_rss, events: $events, computer_starts_refused: $refused}' 2>/dev/null
}
log_mark $LOG/celld.log /run/fragment-home/stats-at
log_mark $LOG/bridge.log /run/fragment-home/bridge-at
# and, for a wildcard home, its certificate: while the one in use is due
# for renewal (or no longer serves), the issuer's next answer is looked for
( said=false; if [ "$certificate" != acme ] || [ -s "$account" ]; then said=true; fi
  while sleep 60; do
    line=$(stats_line) && [ -n "$line" ] && say "stats $line"
    $said || { acme_account && said=true; } || true
    [ "$certificate" != wildcard ] || [ ! -s $TLS/caddy-tls ] || tls_tick || true
  done ) &
stats_pid=$!

# a service that exits takes the home down
set +e
wait -n "$celld_pid" "${pids[@]}"
code=$?
say "a service exited ($code): stopping"
stop_all || say "its data disk left open (held)"
exit 1
