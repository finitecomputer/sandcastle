#!/usr/bin/env bash
# The front door's whole cycle, offline (docs/nitro-home.md, "A home
# asleep"), as any user with unprivileged user namespaces:
#
#   ./door-test.sh <nitro-home-door>
#
# In a network namespace of its own (so 443 is free to bind): a fake home
# that checks the PROXY header and answers, a fake engine with another
# home's computer running, and fake `systemctl` and `aws`, the latter
# listing one wake entry 4 minutes ahead and celld's 1970 seed. It checks:
# a connection wakes the home asleep; the next takes it at once; a name no
# home holds is closed; the home is put to sleep once idle (60 s) with its
# next wake at that entry's minute; the entry's minute wakes it; asleep
# again and started by another (as a deploy's switch does), it is given its
# whole idle from that start. About 9 minutes. Prints the door's lines;
# exits nonzero on any check that fails.
set -euo pipefail
bin=$(realpath "${1:?the nitro-home-door to test}")
D=$(mktemp -d /tmp/door-test.XXXXXX)
trap 'rm -rf "$D"' EXIT
mkdir -p "$D/bin" "$D/homes/t1/current" "$D/run"
cat > "$D/home.py" <<'PY'
# A fake home: 127.0.0.1:443, reads the PROXY v2 header and the client's
# first bytes, answers HOME-OK and the client's address it was given.
import socket, struct, sys, time
log = open(sys.argv[1], "a", buffering=1)
s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("127.0.0.1", 443)); s.listen(16)
log.write(f"{time.time():.3f} home up\n")
while True:
    c, _ = s.accept()
    h = b""
    while len(h) < 16:
        b = c.recv(16 - len(h))
        if not b: break
        h += b
    if len(h) < 16 or h[:12] != b"\r\n\r\n\x00\r\nQUIT\n":
        log.write(f"{time.time():.3f} no proxy header ({len(h)} bytes)\n"); c.close(); continue
    n = struct.unpack(">H", h[14:16])[0]; a = c.recv(n)
    src = socket.inet_ntoa(a[0:4]); sport = struct.unpack(">H", a[8:10])[0]
    first = c.recv(5)
    log.write(f"{time.time():.3f} conn from {src}:{sport} first {first.hex()}\n")
    c.sendall(f"HOME-OK {src}:{sport}\n".encode()); c.close()
PY
cat > "$D/engine.py" <<'PY'
# fake engine: GET /v1/containers -> one running computer of another home
import socket, os, sys
p = sys.argv[1]
try: os.unlink(p)
except FileNotFoundError: pass
s = socket.socket(socket.AF_UNIX); s.bind(p); s.listen(8)
body = b'[{"name":"x","running":true,"egressTo":"unix:/run/nitro-home/t2/egress.sock"}]'
while True:
    c, _ = s.accept(); c.recv(4096)
    c.sendall(b"HTTP/1.0 200 OK\r\ncontent-type: application/json\r\ncontent-length: %d\r\n\r\n" % len(body) + body); c.close()
PY
cat > "$D/client.py" <<'PY'
# a real ClientHello for the name given, through the door; prints the answer
import socket, ssl, sys, time
name, port = sys.argv[1], int(sys.argv[2])
ctx = ssl.create_default_context(); i, o = ssl.MemoryBIO(), ssl.MemoryBIO()
obj = ctx.wrap_bio(i, o, server_hostname=name)
try: obj.do_handshake()
except ssl.SSLWantReadError: pass
hello = o.read()
t = time.time(); c = socket.create_connection(("127.0.0.1", port)); c.sendall(hello)
got = c.recv(200); print(f"{name}: {got.decode().strip() or '(closed)'} in {time.time()-t:.2f}s")
PY
cat > "$D/bin/systemctl" <<'SH'
#!/usr/bin/env bash
# fake systemctl, for nitro-home@t1 alone
pidf=$D/run/home.pid
alive() { [ -s "$pidf" ] && kill -0 "$(cat "$pidf")" 2>/dev/null; }
echo "systemctl $*" >> "$D/run/systemctl.log"
case "$1" in
  is-active) alive && exit 0 || exit 3 ;;
  show) if alive; then echo ActiveState=active; echo "ActiveEnterTimestamp=@$(stat -c %Y "$pidf")"; else echo ActiveState=inactive; echo ActiveEnterTimestamp=; fi; exit 0 ;;
  start) alive || { ( sleep 1.5; exec python3 -I "$D/home.py" "$D/run/home.log" ) & echo $! > "$pidf"; }; exit 0 ;;
  stop) if alive; then kill "$(cat "$pidf")"; sleep 0.5; rm -f "$pidf"; fi; exit 0 ;;
esac
SH
cat > "$D/bin/aws" <<'SH'
#!/usr/bin/env bash
# fake aws: one wake entry, and celld's inventory seed
printf '["homes/t1/sealed/wake/entries/%s/", "homes/t1/sealed/wake/entries/1970-01-01T00:00/"]\n' "$(cat "$D/run/next-minute")"
SH
sed -i "s|\$D|$D|g" "$D/bin/systemctl" "$D/bin/aws"
chmod +x "$D/bin/systemctl" "$D/bin/aws"
cat > "$D/homes/t1/current/home.json" <<'JSON'
{"guest_addr": "127.0.0.1", "env": ["HOME_PLATFORM=t1.homes.example.org", "HOME_SUFFIX=t1.homes.example.org", "HOME_REGION=us-east-2", "HOME_BUCKET=s3://b/homes/t1", "HOME_ENGINE=bridge"], "to_guest": [{"port": 5003, "socket": "/run/nitro-home/t1/egress.sock"}]}
JSON
cat > "$D/scenario.sh" <<SH
set -u
ip link set lo up
cd "$D"
cleanup() { kill \$(jobs -p) 2>/dev/null; [ -s run/home.pid ] && kill \$(cat run/home.pid) 2>/dev/null; true; }
trap cleanup EXIT
python3 -I "$D/engine.py" engine.sock &
date -u -d '+4 min' +%Y-%m-%dT%H:%M > run/next-minute
sleep 0.5
PATH="$D/bin:\$PATH" "$bin" --listen 127.0.0.1:8443 --homes "$D/homes" --engine engine.sock --idle-s 60 --aws "$D/bin/aws" > run/door.log 2>&1 &
sleep 1
python3 -I "$D/client.py" x.t1.homes.example.org 8443 > run/c1
python3 -I "$D/client.py" t1.homes.example.org 8443 > run/c2
python3 -I "$D/client.py" evil.example.org 8443 > run/c3 2>&1 || true
for i in \$(seq 80); do sleep 5; grep -q '"why":"alarm"' run/door.log && break; done
python3 -I "$D/client.py" x.t1.homes.example.org 8443 > run/c4
# asleep again, then started by another (a deploy's switch, an operator, the
# parent's boot): it gets its whole idle from that start
for i in \$(seq 60); do sleep 5; [ "\$(grep -c '"door":"asleep"' run/door.log)" -ge 2 ] && break; done
PATH="$D/bin:\$PATH" systemctl start nitro-home@t1
sleep 50
if PATH="$D/bin:\$PATH" systemctl is-active nitro-home@t1; then echo awake; else echo asleep; fi > run/outside-50s
for i in \$(seq 30); do sleep 5; [ "\$(grep -c '"door":"asleep"' run/door.log)" -ge 3 ] && break; done
SH
timeout 780 unshare -rn bash "$D/scenario.sh"
cat "$D/run/door.log"
fail=0
check() { if eval "$2"; then echo "ok: $1"; else echo "FAILED: $1"; fail=1; fi; }
next=$(python3 -I -c 'import sys,datetime as d; print(int(d.datetime.strptime(sys.argv[1],"%Y-%m-%dT%H:%M").replace(tzinfo=d.timezone.utc).timestamp()*1000))' "$(cat "$D/run/next-minute")")
check "a connection wakes the home asleep" 'grep -q "^x.t1.homes.example.org: HOME-OK 127.0.0.1:" "$D/run/c1" && grep -q "\"why\":\"connection\"" "$D/run/door.log"'
check "the home is given the client's address" 'grep -q "conn from 127.0.0.1:" "$D/run/home.log"'
check "the next connection takes it at once" 'grep -q "HOME-OK" "$D/run/c2" && [ "$(grep -c "\"door\":\"woke\"" "$D/run/door.log")" -le 2 ]'
check "a name no home holds is closed" '! grep -q HOME-OK "$D/run/c3"'
check "idle, it sleeps with its next wake at the entry's minute" 'grep -q "\"door\":\"asleep\".*\"next_wake_ms\":$next" "$D/run/door.log"'
check "the entry's minute wakes it" 'grep -q "\"why\":\"alarm\"" "$D/run/door.log" && grep -q HOME-OK "$D/run/c4"'
check "a home another started gets its whole idle from that start" '[ "$(cat "$D/run/outside-50s")" = awake ] && [ "$(grep -c "\"door\":\"asleep\"" "$D/run/door.log")" -ge 3 ]'
exit $fail
