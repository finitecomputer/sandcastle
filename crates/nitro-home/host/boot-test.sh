#!/usr/bin/env bash
# entry.sh booted whole in a container, every program it starts a stand-in,
# and its console read as the parent reads it (sandcastle's guest sends the
# workload's stdout and stderr, line by line). On a Docker host:
#
#   crates/nitro-home/host/boot-test.sh
#
# The stand-ins (in a temporary build context): KMS's and the sealed
# bundle's tools answer as a first boot's would; the disk is a file at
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
# it.
#
# ENTRY_SH and CONSOLE_SH name other copies (a fail-first run). The run
# takes about 80 s: the stats line comes a minute after serving.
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
cleanup() {
    docker rm -f "$name" "$name-again" > /dev/null 2>&1 || true
    on_disk rm -rf /var/lib/fragment-home/log /var/lib/fragment-home/celld /var/lib/fragment-home/caddy > /dev/null 2>&1 || true
    on_disk find /var/lib/fragment-home -mindepth 1 -delete > /dev/null 2>&1 || true
    docker rmi -f "$name" > /dev/null 2>&1 || true
    rm -rf "$work"
}
trap cleanup EXIT
ok() { echo "ok: $*"; }
fail() { echo "FAILED: $*"; echo "--- the console:"; docker logs "$name" 2>&1 | tail -n 40 || true; exit 1; }
CANARY="BOOT-CANARY-$$-$RANDOM"
ctx=$work/ctx
mkdir -p "$ctx/stub" "$ctx/opt" "$work/disk"

# the stand-ins, each at the path entry.sh runs it from
stub() { printf '#!/bin/bash\n%s\n' "$2" > "$ctx/stub/$1"; chmod 755 "$ctx/stub/$1"; }
stub nitro-key 'case "$1" in
  settime) echo "nitro-key: a word of its own before the disk, $(cat /opt/fragment-home/canary)" >&2; date -u +%s ;;
  attest) echo a1b2c3d4 ;;
  wake|new) while [ $# -gt 0 ]; do [ "$1" = --out ] && echo 00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff > "$2"; shift; done
            echo "{\"wrapped\":\"d3JhcHBlZA\"}" ;;
esac'
stub nitro-home-guest 'case "$1" in
  wrapped) echo d3JhcHBlZA ;;
  open) out=$(sed -n "s/.*--out \([^ ]*\).*/\1/p" <<< "$*")
        mkdir -p "$out/store" "$out/aws"
        echo v > "$out/store/one"; echo id > "$out/aws/access-key-id"; echo s > "$out/aws/secret-access-key"; echo "{}" > "$out/bucket-seal.json" ;;
  ask) exec sleep infinity ;;
esac'
stub bao 'case "$1 $2" in
  "server -dev"*) exec sleep infinity ;;
  "policy write") cat > /dev/null ;;
  "kv put") echo "bao: a word of its own after the disk, $(cat /opt/fragment-home/canary)" >&2 ;;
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
stub dumpe2fs 'exit 1'
# curl as entry.sh uses it, but the front door's own check (no Caddy here)
stub curl 'case "$*" in *--resolve*:443:*) exit 0 ;; esac; exec /usr/bin/curl "$@"'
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
docker run -d --name "$name" "${settings[@]}" -e HOME_ENGINE=bridge -v "$work/vdd:/dev/vdd" \
    -v "$work/disk:/var/lib/fragment-home" "$name" > /dev/null
# serving, then a stats line (a minute after), then a graceful stop
for _ in $(seq 120); do docker logs "$name" 2>&1 | grep -q 'home: serving in' && break; sleep 1; done
docker logs "$name" 2>&1 | grep -q 'home: serving in' || fail "the home never said it served"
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
