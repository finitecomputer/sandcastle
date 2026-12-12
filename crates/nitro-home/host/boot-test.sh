#!/usr/bin/env bash
# entry.sh booted whole in a container, every program it starts a stand-in,
# and its console read as the parent reads it (sandcastle's guest sends the
# workload's stdout and stderr, line by line). On a Docker host:
#
#   crates/nitro-home/host/boot-test.sh
#
# The stand-ins (in a temporary build context): KMS's tool makes a key and
# its wrapped form and opens that form again; the sealed bundle's tool
# answers as a first boot's would, and makes the home's secrets as
# src/made.rs does (the lasting ones of the home's key); S3 is a fake
# behind curl (/aws, the test's, kept across boots); the disk is a file at
# /dev/vdd, dm-crypt and mount are no-ops, and umount is busy while any
# process holds a file on the mount; OpenBao, macrofiche, the door, the
# ask service and Caddy wait; celld logs, at its migration, its deploy
# and as it serves, lines that carry a canary: a WARN and an ERROR of its
# own, a cell's console.error and console.warn, and a plain line; the
# bridge logs refused starts, both forms, and lines that refuse none; a
# small server answers celld's health and state and OpenBao's health.
#
# What it proves: a console that can't open says one fixed line; every
# line of the console is a `home: ` line of entry.sh's own, the canary is
# in none of them, the stats line counts celld's lines (its own event
# names, the cell's by level) and the bridge's refused starts, the stop
# closes the data disk with nothing holding it, and the canary is on the
# home's disk, so the lines were logged and kept inside. Then the data
# disk: a new one gets its filesystem before its header, and a second
# boot on it, opening to no filesystem, is refused with nothing made over
# it. Then the home's own secrets: a first boot makes the home's key and
# keeps its wrapped form beside the bucket's counter (where none is) and
# the key on its disk, and seeds what it made with the bundle's, no
# credential on a command line; a wake takes the disk's key and asks
# neither KMS nor the bucket for it; a new disk takes it from beside the
# counter; the lasting secrets are the same each time and the boot's own
# new; a home whose key is gone while it holds data (in the fleet bucket,
# or beside the counter) is refused, no key made; and a bundle rendered
# before the home made its own is refused.
#
# ENTRY_SH and CONSOLE_SH name other copies (a fail-first run). The run
# takes about 100 s: the stats line comes a minute after serving.
set -euo pipefail
here=$(dirname "$(realpath "$0")")
ENTRY_SH=${ENTRY_SH:-$here/entry.sh}
CONSOLE_SH=${CONSOLE_SH:-$here/console.sh}
BASE=${BOOT_TEST_BASE:-debian:trixie-slim}
work=$(mktemp -d)
name=nitro-home-boot-test-$$
# the home's disk is root's (entry.sh's umask 077): read and removed from
# a container of the same image
on_disk() { docker run --rm -v "$work/disk:/var/lib/fragment-home" "$name" "$@"; }
# the fake S3's buckets and the record of the calls (/aws/calls, and what
# OpenBao was seeded with, /aws/bao.seeded): root's too
on_aws() { docker run --rm -v "$work/aws:/aws" "$name" "$@"; }
boots=(again wake newdisk lost lost-counter old missing race-list race-put)
cleanup() {
    docker rm -f "$name" "${boots[@]/#/$name-}" > /dev/null 2>&1 || true
    docker run --rm -v "$work:/w" "$name" find /w -mindepth 1 -delete > /dev/null 2>&1 || true
    docker rmi -f "$name" > /dev/null 2>&1 || true
    rm -rf "$work"
}
trap cleanup EXIT
ok() { echo "ok: $*"; }
fail() { echo "FAILED: $*"; echo "--- the console:"; docker logs "$name" 2>&1 | tail -n 40 || true; exit 1; }
CANARY="BOOT-CANARY-$$-$RANDOM"
ctx=$work/ctx
mkdir -p "$ctx/stub" "$ctx/opt" "$work/disk" "$work/aws/s3/b" "$work/aws/s3/c"

# the stand-ins, each at the path entry.sh runs it from
stub() { printf '#!/bin/bash\n%s\n' "$2" > "$ctx/stub/$1"; chmod 755 "$ctx/stub/$1"; }
stub nitro-key 'case "$1" in
  settime) echo "nitro-key: a word of its own before the disk, $(cat /opt/fragment-home/canary)" >&2; date -u +%s ;;
  attest) echo a1b2c3d4 ;;
  new|wake) m=$1 out= w=; shift
            while [ $# -gt 0 ]; do case "$1" in --out) out=$2; shift ;; --wrapped) w=$2; shift ;; esac; shift; done
            # its wrapped form the key in base64, opened again by wake
            if [ "$m" = new ]; then k=$(head -c 32 /dev/urandom | od -An -tx1 | tr -d " \n"); w=$(printf %s "$k" | base64 -w0); else k=$(printf %s "$w" | base64 -d); fi
            echo "kms $m ${STUB_BOOT:-}" >> /aws/calls
            # its file made new, never over one (create_new)
            [ ! -e "$out" ] || { echo "nitro-key: $out: File exists" >&2; exit 1; }
            printf %s "$k" > "$out"
            echo "{\"wrapped\":\"$w\"}" ;;
esac'
stub nitro-home-guest 'case "$1" in
  wrapped) echo d3JhcHBlZA ;;
  open) out=$(sed -n "s/.*--out \([^ ]*\).*/\1/p" <<< "$*")
        mkdir -p "$out/store" "$out/aws"
        echo v > "$out/store/one"; echo id > "$out/aws/access-key-id"; echo fleetsecret > "$out/aws/secret-access-key"
        echo "{\"bucket\":\"s3://c\",\"name\":\"homes/t1/bucket\",\"region\":\"us-east-2\",\"access_key_id\":\"cid\",\"secret_access_key\":\"countersecret\"}" > "$out/bucket-counter.json"
        # a bundle rendered before the home made its own secrets
        [ -z "${STUB_OLD_BUNDLE:-}" ] || echo "{}" > "$out/bucket-seal.json" ;;
  made) k= out=; shift
        while [ $# -gt 0 ]; do case "$1" in --key-file) k=$2; shift ;; --out) out=$2; shift ;; esac; shift; done
        key=$(cat "$k"); rm -f "$k"
        [ ${#key} = 64 ] || exit 1
        for n in store/fragment-host-secret bucket-seal.key store/fragment-codestorage-private-key codestorage.pub.pem store/fragment-workos-api-key door-client.sha256 door/secret; do [ ! -e "$out/$n" ] || exit 1; done
        mkdir -p "$out/door"
        r() { head -c 16 /dev/urandom | od -An -tx1 | tr -d " \n"; }
        printf "host %s" "$key" | sha256sum | cut -c1-64 | tr -d "\n" > "$out/store/fragment-host-secret"
        printf "seal %s" "$key" | sha256sum | cut -c1-43 | tr -d "\n" > "$out/bucket-seal.key"
        printf "PRIVATE %s" "$(r)" > "$out/store/fragment-codestorage-private-key"
        printf "PUBLIC %s" "$(r)" > "$out/codestorage.pub.pem"
        c="sk_home_$(r)"; printf %s "$c" > "$out/store/fragment-workos-api-key"
        printf %s "$c" | sha256sum | cut -c1-64 | tr -d "\n" > "$out/door-client.sha256"
        r > "$out/door/secret"
        echo "{\"made\":7}" ;;
  ask) exec sleep infinity ;;
esac'
stub bao 'case "$1 $2" in
  "server -dev"*) exec sleep infinity ;;
  "policy write") cat > /dev/null ;;
  "kv put") [ "$4" != one ] || echo "bao: a word of its own after the disk, $(cat /opt/fragment-home/canary)" >&2
            echo "${STUB_BOOT:-} $4 $(sha256sum < "${5#value=@}" | cut -c1-16)" >> /aws/bao.seeded ;;
  "token create") echo token ;;
esac
exit 0'
for p in macrofiche fragment-identity-door esbuild; do stub "$p" 'exec sleep infinity'; done
# the bridge, once the stats line counts from here: an image no pin names
# (refused before it booted), a start destroyed as it waited, a computer
# that didn't attest, and two lines that refuse no start; then it loops,
# as a service that runs on (its sleep, and a helper's, children the stop
# must not leave holding the disk)
cat > "$ctx/stub/sandcastle-bridge" <<'EOF'
#!/bin/bash
canary=$(cat /opt/fragment-home/canary)
# a helper of its own, with a child of its own: once the bridge is gone,
# that child is a grandchild of the home's, still holding the bridge's log
( sleep 1000; : ) &
until [ -e /run/fragment-home/bridge-at ]; do sleep 0.2; done
sleep 1
echo "sandcastle-bridge: c1: its image's PCR0 ab12 is no pin: waiting up to 30 s for it"
echo "sandcastle-bridge: c1: refused: PCR0 ab12 is no image this home runs (this node's measure of $canary); no computer was booted"
echo "sandcastle-bridge: c2: refused: destroyed while its start waited for its image's pin"
echo "sandcastle-bridge: c3: refused, destroyed: the computer did not attest: $canary"
echo "sandcastle-bridge: vsock 5003: $canary: connection refused" >&2
while :; do sleep 30; done
EOF
chmod 755 "$ctx/stub/sandcastle-bridge"
# umount as the kernel's: busy while any process holds a file (or its
# working directory) on the mount; what it found kept at /umount.result
cat > "$ctx/stub/umount" <<'EOF'
#!/bin/bash
held=$(for f in /proc/[0-9]*/fd/* /proc/[0-9]*/cwd; do
    l=$(readlink "$f" 2> /dev/null) || continue
    case "$l" in "$1"|"$1"/*) p=${f#/proc/}; p=${p%%/*}; echo "$p $(tr '\0' ' ' < /proc/$p/cmdline 2> /dev/null | head -c 80) $l" ;; esac
done | sort -u)
if [ -n "$held" ]; then printf 'busy\n%s\n' "$held" > /umount.result; exit 32; fi
echo closed > /umount.result
EOF
chmod 755 "$ctx/stub/umount"
# Caddy registers its ACME account, as at its first order
stub caddy 'a=$XDG_DATA_HOME/acme/acme-v02.api.letsencrypt.org-directory/users/default
mkdir -p "$a" && echo "{\"location\":\"https://acme-v02.api.letsencrypt.org/acme/acct/123\"}" > "$a/default.json"
exec sleep infinity'
stub celld 'say() { echo "$(date -u +%Y-%m-%dT%H:%M:%S.000000Z) $*"; }
canary=$(cat /opt/fragment-home/canary)
case "$1" in
  seal-bucket) say " WARN celld::seal_bucket_cli: copying /fragments/$canary/db event=\"seal_copy_slow\""
               say " INFO celld::seal_bucket_cli: sealed: 3 objects, 4096 bytes, each read back and equal to its plain copy; the plain objects are untouched" ;;
  deploy) say " INFO celld::fleet: deployed /fragments/$canary" ;;
  *) echo $$ > /run/celld-stub.pid
     trap "exit 0" TERM
     say " INFO celld::server: listening on 127.0.0.1:8080"
     while :; do
       say " WARN celld::fleet: lease slow for $canary event=\"lease_renewal_slow\" ms=900"
       say "ERROR celld::http: a request to /$canary failed event=\"$canary\""
       say " INFO cell_console: ERROR diary entry $canary"
       say " INFO cell_console: WARN $canary"
       say " INFO cell_console: hello $canary"
       echo "a line of celld that is no log line: $canary" >&2
       sleep 5 & wait $!
     done ;;
esac'
# the disk's and mount's own tools: a first boot's disk, opened as is
for p in dmsetup mount; do stub "$p" 'exit 0'; done
# mkfs: each call kept on the home's disk (a directory of the test's), and
# whether the disk's header was written yet
stub mkfs.ext4 'h=$(dd if=/dev/vdd bs=4096 count=1 status=none | tr -d "\000")
if [ -n "$h" ]; then echo header; else echo blank; fi >> /var/lib/fragment-home/mkfs.calls'
stub mountpoint 'exit 1'
stub blockdev 'echo 2097152'
# a disk opens to a filesystem only when the boot says so (STUB_DISK_FS=ok)
stub dumpe2fs '[ "${STUB_DISK_FS:-}" = ok ]'
# curl as entry.sh uses it: an S3 bucket at https://<bucket>.s3.<region>.amazonaws.com/
# answered from /aws/s3/<bucket>/ (objects, a write only where none is when
# asked, a listing's count), each call kept in /aws/calls with its boot,
# whose credentials it came with (its config on stdin), and whether any
# argument held a secret; the front door's own check passes; the rest is
# curl's
cat > "$ctx/stub/curl" <<'CURL'
#!/usr/bin/python3
import os, re, sys
args = sys.argv[1:]
if "--resolve" in args and any(":443:" in a for a in args):
    sys.exit(0)
url = next((a for a in reversed(args) if a.startswith("https://")), "")
m = re.match(r"https://([a-z0-9.-]+)\.s3\.([a-z0-9-]+)\.amazonaws\.com/(.*)$", url)
if not m:
    os.execv("/usr/bin/curl", ["curl"] + args)
bucket, _region, rest = m.groups()
def opt(name, default=None):
    return args[args.index(name) + 1] if name in args else default
method, out = opt("-X", "GET"), opt("-o", "/dev/null")
headers = [args[i + 1] for i, a in enumerate(args) if a == "-H"]
user = "-"
if opt("-K") == "-":
    for line in sys.stdin.read().splitlines():
        u = re.match(r'user = "([^:]*):(.*)"$', line)
        if u:
            user = u.group(1) + (" ARGV-HOLDS-SECRET" if any(u.group(2) in a for a in args) else "")
def answer(code, body=b""):
    with open("/aws/calls", "a") as f:
        f.write(f"s3 {os.environ.get('STUB_BOOT', '')} {user} {method} {bucket}/{rest} {code}\n")
    if out != "/dev/null":
        open(out, "wb").write(body)
    sys.stdout.write(str(code))
    sys.exit(0)
# each bucket answers its own IAM user alone: the counter's (c), the fleet's (b)
if user != {"c": "cid", "b": "id"}.get(bucket):
    answer(403)
root = f"/aws/s3/{bucket}"
# another start of the same home, keeping its key (STUB_WINNER's, wrapped
# as the nitro-key stand-in wraps) beside the counter just before this
# boot lists the counter's prefix (list) or writes its own (put)
race = os.environ.get("STUB_S3_RACE", "")
won = os.path.join(root, "homes/t1/home-key")
def winner():
    import base64
    os.makedirs(os.path.dirname(won), exist_ok=True)
    open(won, "wb").write(base64.b64encode(os.environ["STUB_WINNER"].encode()))
if race == "list" and bucket == "c" and rest.startswith("?") and not os.path.exists(won):
    winner()
if race == "put" and bucket == "c" and method == "PUT" and rest.endswith("home-key") and not os.path.exists(won):
    winner()
if rest.startswith("?"):
    q = dict(p.split("=", 1) for p in rest[1:].split("&"))
    prefix = q.get("prefix", "").replace("%2F", "/")
    n = sum(1 for d, _, fs in os.walk(root) for f in fs if os.path.relpath(os.path.join(d, f), root).startswith(prefix))
    answer(200, f"<ListBucketResult><KeyCount>{min(n, int(q.get('max-keys', 1000)))}</KeyCount></ListBucketResult>".encode())
path = os.path.join(root, rest)
if method == "GET":
    # a missing object: 403 where the reader may list only its own prefix
    answer(200, open(path, "rb").read()) if os.path.isfile(path) else answer(int(os.environ.get("STUB_S3_MISSING", "404")))
if method == "PUT":
    if "If-None-Match: *" in headers and os.path.exists(path):
        answer(412)
    data = opt("--data-binary", "")
    os.makedirs(os.path.dirname(path), exist_ok=True)
    open(path, "wb").write(open(data[1:], "rb").read() if data.startswith("@") else data.encode())
    answer(200)
answer(405)
CURL
chmod 755 "$ctx/stub/curl"
# celld's health and state, and OpenBao's health
cat > "$ctx/stub/serve.py" <<'PY'
import http.server, json, os, signal, socketserver, threading
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        body = json.dumps({"deployment": {"cells": {"a": 1}, "version": "v1", "generation": 1, "isolates": {"cells": 1}}}).encode()
        self.send_response(200); self.send_header("content-length", str(len(body))); self.end_headers(); self.wfile.write(body)
    def do_POST(self):
        # celld's /shutdown: the stand-in stops
        if self.path.startswith("/shutdown"):
            try:
                os.kill(int(open("/run/celld-stub.pid").read()), signal.SIGTERM)
            except (OSError, ValueError):
                pass
        self.do_GET()
    def log_message(self, *a): pass
for port in (8080, 8081, 8200):
    s = socketserver.ThreadingTCPServer(("127.0.0.1", port), H)
    threading.Thread(target=s.serve_forever, daemon=True).start()
threading.Event().wait()
PY
# celld's own event names, as home-build.sh takes them from its source
printf '%s\n' lease_renewal_slow seal_copy_slow > "$ctx/opt/celld-events"
cp "$ENTRY_SH" "$ctx/opt/entry.sh"
cp "$CONSOLE_SH" "$ctx/opt/console.sh"
cp "$here/tls.sh" "$ctx/opt/tls.sh"
echo "$CANARY" > "$ctx/opt/canary"
echo '{}' > "$ctx/opt/sealed.json"
mkdir -p "$ctx/release/cell"
echo r1 > "$ctx/release/release-id"
echo '{"clients": [{"client_id": "home", "redirect_uris": ["https://t1.homes.example/auth/callback"]}]}' > "$ctx/release/door.json"
: > "$ctx/release/hosts"
cat > "$ctx/Dockerfile" <<'EOF'
ARG BASE
FROM ${BASE}
RUN apt-get update -qq && apt-get install -y -qq --no-install-recommends ca-certificates curl jq procps python3 > /dev/null && rm -rf /var/lib/apt/lists/*
COPY stub/ /usr/local/bin/
COPY opt/ /opt/fragment-home/
COPY release/ /opt/fragment-home/release/
RUN mv /usr/local/bin/curl /usr/local/sbin/curl && chmod 0755 /opt/fragment-home/entry.sh
CMD ["/bin/bash", "-c", "(python3 /usr/local/bin/serve.py > /dev/null 2>&1 &) && exec /opt/fragment-home/entry.sh"]
EOF
docker build -q --load --build-arg "BASE=$BASE" -t "$name" "$ctx" > /dev/null
settings=(-e HOME_BUCKET=s3://b/homes/t1 -e HOME_REGION=us-east-2 -e HOME_PLATFORM=t1.homes.example -e HOME_SUFFIX=t1.homes.example)

# a console that can't open (here, a user who can't make its tmpfs): one
# fixed line, and no program's own words
docker run --rm --user 65534 "${settings[@]}" "$name" /opt/fragment-home/entry.sh > "$work/unopened" 2>&1 && fail "a home whose console can't open runs on"
[ "$(cat "$work/unopened")" = "home: failed: its console" ] || { echo "--- what it said:"; cat "$work/unopened"; fail "a console that can't open says one fixed line, nothing else"; }
ok "a console that can't open: 'home: failed: its console', nothing else"

# the disk's first block and its blocks: a file of the test's, blank, so a
# second boot opens the same disk
head -c 8388608 /dev/zero > "$work/vdd"
docker run -d --name "$name" "${settings[@]}" -e HOME_ENGINE=bridge -e STUB_BOOT=a -v "$work/vdd:/dev/vdd" \
    -v "$work/disk:/var/lib/fragment-home" -v "$work/aws:/aws" "$name" > /dev/null
# serving, then a stats line (a minute after), then a graceful stop
for _ in $(seq 120); do docker logs "$name" 2>&1 | grep -q 'home: serving in' && break; sleep 1; done
docker logs "$name" 2>&1 | grep -q 'home: serving in' || fail "the home never said it served"
# what the first boot made, read inside it as it serves (its tmpfs, its disk)
inside() { docker exec "$name" "$@"; }
[ "$(inside jq -r '.clients[0].client_secret_sha256' /run/fragment-home/door.json)" = "$(inside sh -c 'sha256sum < /run/fragment-home/secrets/store/fragment-workos-api-key | cut -c1-64')" ] \
    || fail "the door's config holds the SHA-256 of the cell's secret at the door, made this boot"
inside jq -e --rawfile k /run/fragment-home/secrets/bucket-seal.key --slurpfile c /run/fragment-home/secrets/bucket-counter.json '.key == $k and .counter == $c[0]' /run/fragment-home/bucket-seal.json > /dev/null \
    || fail "the bucket's seal is the home's key's, and the counter's place and credentials"
[ "$(inside stat -c %a /run/fragment-home/bucket-seal.json)" = 600 ] || fail "the bucket's seal is owner-only"
! inside test -e /run/fragment-home/home.key || fail "the home's key leaves the tmpfs once its secrets are made"
made_values=()
for f in /run/fragment-home/secrets/store/fragment-host-secret /run/fragment-home/secrets/bucket-seal.key /run/fragment-home/secrets/store/fragment-workos-api-key \
    /run/fragment-home/secrets/door/secret /var/lib/fragment-home/home.key; do
    made_values+=("$(inside cat "$f")")
done
for _ in $(seq 90); do docker logs "$name" 2>&1 | grep -q 'home: stats ' && break; sleep 1; done
docker stop -t 30 "$name" > /dev/null
docker logs "$name" > "$work/console" 2>&1

# every line of the console is entry.sh's own, and none carries the canary
others=$(grep -v '^home: ' "$work/console" || true)
[ -z "$others" ] || fail "every console line is a 'home: ' line; these aren't: $(head -c 600 <<< "$others")"
! grep -q "$CANARY" "$work/console" || fail "the canary reached the console: $(grep "$CANARY" "$work/console" | head -c 600)"
ok "a whole boot's console, $(wc -l < "$work/console") lines: each a 'home: ' line, none with the canary"
grep -q '^home: the bucket sealed in [0-9]* ms (3 objects, 4096 bytes)$' "$work/console" || fail "the migration said in counts alone"
grep -q '^home: stopped$' "$work/console" || fail "the graceful stop said so"
docker cp "$name:/umount.result" "$work/umount.result" > /dev/null 2>&1 || echo "never asked" > "$work/umount.result"
[ "$(head -n 1 "$work/umount.result")" = closed ] || fail "the stop closed the data disk, nothing holding it; what held it: $(cat "$work/umount.result")"
ok "the migration in counts alone; started, served, stopped, its data disk closed with nothing holding it"
grep -qxF "home: secrets made (the home's key: new)" "$work/console" || fail "a first boot says its key is new"
grep -qxF "home: openbao seeded (4 secrets)" "$work/console" || fail "OpenBao is seeded with the bundle's one and the home's three"
for v in "${made_values[@]}"; do
    [ ${#v} -ge 32 ] || fail "a made secret was read whole"
    ! grep -qF "$v" "$work/console" || fail "a secret the home made reached the console"
done
calls=$(on_aws cat /aws/calls)
! grep -q ARGV-HOLDS-SECRET <<< "$calls" || fail "a bucket's credential was on curl's command line"
# the home's key on a first boot: none beside the counter; the counter's
# and the fleet's prefixes empty, each listed with its own credentials;
# KMS's new key kept there, a write only where none is
key_calls() { grep "^s3 $1 " <<< "$calls" | grep -E 'home-key|list-type' || true; }
[ "$(key_calls a)" = "s3 a cid GET c/homes/t1/home-key 404
s3 a cid GET c/?list-type=2&max-keys=1&prefix=homes%2Ft1%2F 200
s3 a id GET b/?list-type=2&max-keys=1&prefix=homes%2Ft1%2F 200
s3 a cid PUT c/homes/t1/home-key 200" ] || fail "a first boot's calls for its key: $(key_calls a)"
# each boot's calls on KMS, in order: the bundle's key opened first
kms_of() { on_aws cat /aws/calls | awk -v b="$1" '$1 == "kms" && $3 == b { printf "%s ", $2 }'; }
[ "$(kms_of a)" = "wake new new " ] || fail "a first boot opens its bundle's key, and asks KMS for two new keys, its disk's and its own: $(kms_of a)"
[ "$(on_aws cat /aws/s3/c/homes/t1/home-key | base64 -d)" = "$(on_disk cat /var/lib/fragment-home/home.key)" ] || fail "the key kept beside the counter, wrapped, is the one on the disk"
[ "$(on_disk stat -c %a /var/lib/fragment-home/home.key)" = 600 ] || fail "the home's key on its disk is owner-only"
seeded() { on_aws cat /aws/bao.seeded | awk -v b="$1" -v n="$2" '$1 == b && $2 == n { print $3 }'; }
[ "$(on_aws cat /aws/bao.seeded | awk '$1 == "a" { print $2 }' | sort | tr '\n' ' ')" = "fragment-codestorage-private-key fragment-host-secret fragment-workos-api-key one " ] \
    || fail "OpenBao is seeded with the bundle's secret and the three the home made"
ok "a first boot: the home's key made by KMS, kept wrapped beside its counter (written only where none was) and on its disk (owner-only); its secrets made and seeded beside the bundle's; the door's config holds its client's hash; the bucket's seal is the key's and the counter's (owner-only); each bucket called with its own credentials, none on a command line; no secret on the console"
made=$(on_disk cat /var/lib/fragment-home/mkfs.calls) || fail "the mkfs stand-in's record is on the home's disk"
[ "$made" = blank ] || fail "a new disk's filesystem is made once, while its first block is still blank: $made"
[ "$(head -c 19 "$work/vdd")" = "nitro-home-disk v1 " ] || fail "the new disk's header is written, once its filesystem is made"
ok "a new disk: its filesystem made once, then its header"
stats=$(sed -n 's/^home: stats //p' "$work/console" | head -n 1)
[ -n "$stats" ] || fail "a stats line came"
events=$(jq -c '.events' <<< "$stats")
jq -e '.events.lease_renewal_slow >= 1 and .events.other >= 1 and .events["app.error"] >= 1 and .events["app.warn"] >= 1 and (.events | keys - ["lease_renewal_slow", "other", "app.error", "app.warn"] | length == 0)' <<< "$stats" > /dev/null \
    || fail "the stats line counts celld's own names, other, and a cell's levels alone: $events"
ok "the stats line counts celld's lines by its own event names and a cell's by level: $events"
refused=$(jq -c '.computer_starts_refused' <<< "$stats")
[ "$refused" = 3 ] || fail "the stats line counts each start the bridge refused, both its forms, and no other line: $refused, not 3"
ok "the stats line counts the bridge's refused starts, both forms: $refused"
# the lines were logged, and stayed inside: on the home's disk
on_disk grep -q "$CANARY" /var/lib/fragment-home/log/celld.log || fail "celld's lines are in its log on the home's disk"
on_disk grep -q "$CANARY" /var/lib/fragment-home/log/seal-migrate.log || fail "the migration's lines are in its log on the home's disk"
on_disk grep -q "$CANARY" /var/lib/fragment-home/log/bridge.log || fail "the bridge's lines are in its log on the home's disk"
[ "$(on_disk grep -c "$CANARY" /var/lib/fragment-home/log/home.log)" = 2 ] || fail "a program's own words before the disk opened and after are in home.log on the disk"
ok "celld's, the migration's, and other programs' words (before the disk opened and after), the canary in them, are on the home's disk"

# a second boot on the same disk, which now opens to no filesystem (as if
# its header were another disk's, or its blocks changed): refused, its
# console says so, and no filesystem is made over what it held
docker run -d --name "$name-again" "${settings[@]}" -v "$work/vdd:/dev/vdd" -v "$work/disk:/var/lib/fragment-home" "$name" > /dev/null
for _ in $(seq 60); do [ "$(docker inspect -f '{{.State.Running}}' "$name-again")" = false ] && break; sleep 1; done
[ "$(docker inspect -f '{{.State.Running}}' "$name-again")" = false ] || { docker logs "$name-again" 2>&1 | tail -n 5; fail "a home whose disk opens to no filesystem stops"; }
docker logs "$name-again" > "$work/console-again" 2>&1
others=$(grep -v '^home: ' "$work/console-again" || true)
[ -z "$others" ] || fail "every console line is a 'home: ' line; these aren't: $(head -c 600 <<< "$others")"
[ "$(tail -n 1 "$work/console-again")" = "home: failed: the data disk opened to no filesystem: refused, nothing on it erased" ] || { cat "$work/console-again"; fail "the refusal is the console's last line"; }
made=$(on_disk cat /var/lib/fragment-home/mkfs.calls) || fail "the mkfs stand-in's record is on the home's disk"
[ "$made" = blank ] || fail "no filesystem is made over a disk that held one (its record holds the first boot's alone): $made"
ok "a disk with a header that opens to no filesystem: refused, nothing made over it"

# <boot> <disk file> <disk dir> [docker args]: a boot as far as its secrets
# (OpenBao seeded) or its refusal, then removed; its console in
# $work/console-<boot>, each line a 'home: ' line
boot_to_secrets() {
    local b=$1 vdd=$2 disk=$3
    shift 3
    docker run -d --name "$name-$b" "${settings[@]}" -e STUB_BOOT="$b" "$@" -v "$vdd:/dev/vdd" -v "$disk:/var/lib/fragment-home" -v "$work/aws:/aws" "$name" > /dev/null
    for _ in $(seq 120); do docker logs "$name-$b" 2>&1 | grep -qE '^home: (openbao seeded|failed)' && break; sleep 0.5; done
    docker logs "$name-$b" > "$work/console-$b" 2>&1
    docker rm -f "$name-$b" > /dev/null
    others=$(grep -v '^home: ' "$work/console-$b" || true)
    [ -z "$others" ] || fail "every console line is a 'home: ' line; these aren't: $(head -c 600 <<< "$others")"
}
# a blank disk of its own for <boot>: its file, and its directory
blank() { head -c 8388608 /dev/zero > "$work/vdd-$1"; mkdir -p "$work/disk-$1"; }

# a wake on the first boot's disk: its key from the disk, KMS asked only
# for the disk's, the bucket not at all; the same lasting secrets, the
# boot's own new
boot_to_secrets wake "$work/vdd" "$work/disk" -e STUB_DISK_FS=ok
grep -qxF "home: secrets made (the home's key: this disk's)" "$work/console-wake" || { cat "$work/console-wake"; fail "a wake takes the disk's key"; }
calls=$(on_aws cat /aws/calls)
[ -z "$(grep '^s3 wake ' <<< "$calls" || true)" ] || fail "a wake asks the bucket nothing for its key: $(grep '^s3 wake ' <<< "$calls")"
[ "$(kms_of wake)" = "wake wake " ] || fail "a wake asks KMS for its bundle's key and its disk's, nothing more: $(kms_of wake)"
[ "$(seeded wake fragment-host-secret)" = "$(seeded a fragment-host-secret)" ] || fail "a wake's host secret is the first boot's"
for n in fragment-workos-api-key fragment-codestorage-private-key; do
    [ "$(seeded wake "$n")" != "$(seeded a "$n")" ] || fail "$n is new each boot"
done
ok "a wake: the home's key the disk's, no KMS call or bucket read for it; the host secret the first boot's, the door's and the code store's new"

# a new disk: the key from beside the counter, opened by KMS; the same
# lasting secrets, the same key now on this disk
blank newdisk
boot_to_secrets newdisk "$work/vdd-newdisk" "$work/disk-newdisk"
grep -qxF "home: secrets made (the home's key: its bucket's)" "$work/console-newdisk" || { cat "$work/console-newdisk"; fail "a new disk takes the key from beside the counter"; }
calls=$(on_aws cat /aws/calls)
[ "$(key_calls newdisk)" = "s3 newdisk cid GET c/homes/t1/home-key 200" ] || fail "a new disk reads the key, and lists or writes nothing: $(key_calls newdisk)"
[ "$(kms_of newdisk)" = "wake new wake " ] || fail "a new disk: KMS opens the bundle's key, makes its disk's, and opens the home's: $(kms_of newdisk)"
[ "$(seeded newdisk fragment-host-secret)" = "$(seeded a fragment-host-secret)" ] || fail "a new disk's host secret is the first boot's"
[ "$(docker run --rm -v "$work/disk-newdisk:/d" "$name" cat /d/home.key)" = "$(on_disk cat /var/lib/fragment-home/home.key)" ] || fail "the new disk holds the home's key"
ok "a new disk: the key from beside the counter, opened by KMS; the host secret the first boot's"

# the key gone from beside the counter while the home holds data, in the
# fleet bucket, then beside the counter: refused, no key made or kept
on_aws sh -c 'rm /aws/s3/c/homes/t1/home-key && mkdir -p /aws/s3/b/homes/t1/sealed && echo x > /aws/s3/b/homes/t1/sealed/x'
for b in lost lost-counter; do
    # beside the counter, a missing object answers 403
    missing=404
    [ "$b" = lost ] || { on_aws sh -c 'rm -r /aws/s3/b/homes/t1/sealed && echo head > /aws/s3/c/homes/t1/bucket'; missing=403; }
    blank "$b"
    boot_to_secrets "$b" "$work/vdd-$b" "$work/disk-$b" -e STUB_S3_MISSING=$missing
    [ "$(tail -n 1 "$work/console-$b")" = "home: failed: the home's key is not beside its bucket's counter ($missing), and the home holds data: refused, no key made" ] \
        || { cat "$work/console-$b"; fail "a home whose key is gone, holding data, is refused ($b)"; }
    [ "$(kms_of "$b")" = "wake new " ] || fail "no key made for the home, the bundle's opened and the disk's made alone ($b): $(kms_of "$b")"
    ! on_aws test -e /aws/s3/c/homes/t1/home-key || fail "nothing kept beside the counter ($b)"
    ! grep -q "^s3 $b .* PUT " <<< "$(on_aws cat /aws/calls)" || fail "nothing written ($b)"
done
ok "a home whose key is gone, holding data in the fleet bucket or beside its counter (missing objects 404 or 403): refused, no key made, nothing written"

# a first boot where a missing object answers 403 (a reader that may list
# only its own prefix): the listings decide, and a key is made and kept
on_aws rm -rf /aws/s3/c/homes /aws/s3/b/homes
blank missing
boot_to_secrets missing "$work/vdd-missing" "$work/disk-missing" -e STUB_S3_MISSING=403
grep -qxF "home: secrets made (the home's key: new)" "$work/console-missing" || { cat "$work/console-missing"; fail "a first boot whose missing key answers 403 makes one"; }
calls=$(on_aws cat /aws/calls)
[ "$(key_calls missing | awk '{ print $4, $6 }')" = "GET 403
GET 200
GET 200
PUT 200" ] || fail "a 403 read, both prefixes listed, the key kept: $(key_calls missing)"
ok "a first boot whose missing key answers 403: both prefixes listed empty, a key made and kept"

# a first boot outrun by another start of the same home, which keeps its
# key after this boot's read and before its listing (list), or after its
# listing and before its write (put): the other's key taken, none kept
# over it, and this boot's own made-and-lost one never used
winner=$(printf 'ab%.0s' $(seq 32))
for b in race-list race-put; do
    on_aws rm -rf /aws/s3/c/homes /aws/s3/b/homes
    blank "$b"
    boot_to_secrets "$b" "$work/vdd-$b" "$work/disk-$b" -e STUB_S3_RACE="${b#race-}" -e STUB_WINNER="$winner"
    grep -qxF "home: secrets made (the home's key: its bucket's)" "$work/console-$b" || { cat "$work/console-$b"; fail "a first boot outran takes the other's key ($b)"; }
    [ "$(docker run --rm -v "$work/disk-$b:/d" "$name" cat /d/home.key)" = "$winner" ] || fail "the other start's key, on this disk ($b)"
    [ "$(on_aws cat /aws/s3/c/homes/t1/home-key | base64 -d)" = "$winner" ] || fail "the other start's key, still the one beside the counter ($b)"
done
calls=$(on_aws cat /aws/calls)
[ "$(kms_of race-list)" = "wake new wake " ] || fail "outrun before its listing: no key made, the other's opened: $(kms_of race-list)"
[ "$(key_calls race-list | awk '{ print $4, $6 }' | tr '\n' ' ')" = "GET 404 GET 200 GET 200 " ] || fail "outrun before its listing: read, listed, read again: $(key_calls race-list)"
[ "$(kms_of race-put)" = "wake new new wake " ] || fail "outrun before its write: its own made, the other's opened: $(kms_of race-put)"
[ "$(key_calls race-put | awk '{ print $4, $6 }' | tr '\n' ' ')" = "GET 404 GET 200 GET 200 PUT 412 GET 200 " ] || fail "outrun before its write: refused over the other's, read again: $(key_calls race-put)"
ok "a first boot outrun by another start of the home, before its listing or before its write: the other's key, on its disk, none kept over it"

# a bundle rendered before the home made its own secrets: refused
blank old
boot_to_secrets old "$work/vdd-old" "$work/disk-old" -e STUB_OLD_BUNDLE=1
[ "$(tail -n 1 "$work/console-old")" = "home: failed: the bundle holds a bucket seal made outside the home (a release rendered before the home made its own): refused" ] \
    || { cat "$work/console-old"; fail "a bundle with a seal made outside the home is refused"; }
ok "a bundle with a bucket seal made outside the home: refused"
