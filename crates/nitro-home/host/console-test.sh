#!/usr/bin/env bash
# console.sh, and entry.sh's use of it: the home's console (the parent's)
# carries boot steps and counts alone (docs/nitro-home.md, "Logs and
# numbers"). Runs anywhere bash, awk and grep are:
#
#   crates/nitro-home/host/console-test.sh
#
# Each case says what it proves; the script stops at the first that fails.
# ENTRY_SH names another entry.sh for the guard (the last case).
set -euo pipefail
here=$(dirname "$(realpath "$0")")
CONSOLE_SH=${CONSOLE_SH:-$here/console.sh}
ENTRY_SH=${ENTRY_SH:-$here/entry.sh}
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
ok() { echo "ok: $*"; }
fail() { echo "FAILED: $*"; exit 1; }
CANARY="HOME-CONSOLE-CANARY-$$"

# 1. Once open, the console gets `say` lines alone: what the script and any
# program it starts write, on stdout or stderr, goes to the file.
bash -c '
    set -euo pipefail
    . "$1"
    console_open "$2/boot.log"
    say started
    echo "script out $3"
    echo "script err $3" >&2
    sh -c "echo child out $3; echo child err $3 >&2"
    say "door: 2 accounts"
' _ "$CONSOLE_SH" "$work" "$CANARY" > "$work/console" 2>&1
[ "$(cat "$work/console")" = "$(printf 'home: started\nhome: door: 2 accounts')" ] || fail "the console holds only say's lines: $(cat "$work/console")"
[ "$(grep -c "$CANARY" "$work/boot.log")" = 4 ] || fail "every other line is in the file: $(cat "$work/boot.log")"
ok "the console holds say's lines alone; the script's and a child's stdout and stderr are in the file"

# 2. console_move: what the first file held, then everything after, in the
# second (the data disk's); the first is gone.
mkdir -p "$work/m"
bash -c '
    set -euo pipefail
    . "$1"
    console_open "$2/boot.log"
    echo "before the disk"
    console_move "$2/home.log"
    echo "after the disk $3" >&2
    say "disk mounted"
' _ "$CONSOLE_SH" "$work/m" "$CANARY" > "$work/console" 2>&1
[ "$(cat "$work/console")" = "home: disk mounted" ] || fail "after the move, the console still holds say's lines alone: $(cat "$work/console")"
[ "$(cat "$work/m/home.log")" = "$(printf 'before the disk\nafter the disk %s' "$CANARY")" ] || fail "the disk's file holds the tmpfs's lines, then the rest: $(cat "$work/m/home.log")"
[ ! -e "$work/m/boot.log" ] || fail "the tmpfs's file is gone once moved"
ok "console_move: the tmpfs's lines, then every later one, in the disk's file; the console unchanged"

# 3. A service started with fd 3 closed (entry.sh's `3>&-`) can't reach
# the console, even by naming the descriptor.
bash -c '
    . "$1"
    console_open "$2/svc.log"
    sh -c "echo $3 >&3" 3>&- || true
    say served
' _ "$CONSOLE_SH" "$work" "$CANARY" > "$work/console" 2>&1
[ "$(cat "$work/console")" = "home: served" ] || fail "a service with fd 3 closed writes nothing to the console: $(cat "$work/console")"
ok "a service started with fd 3 closed can't write to the console"

# 4. console_events: celld's WARN and ERROR lines counted by celld's own
# event names, any other name as `other`; a cell's console.warn and
# console.error by their level alone; nothing of any line's text.
printf '%s\n' lease_renewal_slow cell_failed > "$work/names"
cat > "$work/celld.log" <<EOF
2026-12-11T10:00:00.000000Z  INFO celld::server: listening on 127.0.0.1:8080
2026-12-11T10:00:00.500000Z  WARN celld::fleet: before the offset event="lease_renewal_slow"
2026-12-11T10:00:01.000000Z  WARN celld::fleet: lease slow event="lease_renewal_slow" ms=900
2026-12-11T10:00:02.000000Z ERROR celld::js: a cell failed event="cell_failed" cell="$CANARY"
2026-12-11T10:00:03.000000Z  WARN celld::http: a request to /$CANARY failed event="${CANARY,,}"
2026-12-11T10:00:04.000000Z  WARN celld::http: no event here $CANARY
2026-12-11T10:00:05.000000Z  INFO cell_console: ERROR my diary $CANARY event="lease_renewal_slow"
2026-12-11T10:00:06.000000Z  INFO cell_console: WARN $CANARY
2026-12-11T10:00:07.000000Z  INFO cell_console: hello $CANARY
EOF
from=$(head -n 2 "$work/celld.log" | wc -c)
got=$(bash -c '. "$1"; console_events "$2" "$3" "$4"' _ "$CONSOLE_SH" "$work/celld.log" "$from" "$work/names")
want='{"app.error":1,"app.warn":1,"cell_failed":1,"lease_renewal_slow":1,"other":2}'
sorted=$(printf '%s' "$got" | python3 -I -c 'import json, sys; print(json.dumps(json.load(sys.stdin), sort_keys=True, separators=(",", ":")))')
[ "$sorted" = "$want" ] || fail "the counts from the offset: $got, not $want"
case "$got" in *"${CANARY,,}"*|*"$CANARY"*) fail "the counts carry no line's text: $got" ;; esac
ok "console_events: celld's own event names, other, and a cell's levels counted; no line's text (from the offset on)"
empty=$(bash -c '. "$1"; console_events "$2" 0 "$3"' _ "$CONSOLE_SH" "$work/none.log" "$work/names")
[ "$empty" = "{}" ] || fail "no log, no counts: $empty"
ok "console_events of a log not there yet: {}"

# 5. entry.sh, as written: it says through console.sh alone (no `>&3` of
# its own, no tee to the console), opens the console before its first
# word, and starts every service with fd 3 closed.
grep -nE '>&3|\btee\b' "$ENTRY_SH" && fail "$ENTRY_SH writes to the console other than through say"
first_say=$(grep -nE '^\s*say ' "$ENTRY_SH" | head -n 1 | cut -d: -f1)
opened=$(grep -nE '^console_open ' "$ENTRY_SH" | head -n 1 | cut -d: -f1)
[ -n "$opened" ] && [ "$opened" -lt "$first_say" ] || fail "$ENTRY_SH opens the console (line ${opened:-none}) before its first say (line $first_say)"
open_services=$(grep -nE '&$' "$ENTRY_SH" | grep -vE '&&$|\) &$|^[0-9]+:\s*caddy_run( --watch)? &$|3>&-' || true)
[ -z "$open_services" ] || fail "every service $ENTRY_SH starts has fd 3 closed; these don't: $open_services"
grep -qE 'caddy_run\(\) \{.*3>&-' "$ENTRY_SH" || fail "caddy_run closes fd 3"
ok "entry.sh says through console.sh alone, opens it first, and starts each service with fd 3 closed"
