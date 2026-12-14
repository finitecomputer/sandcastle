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

# 4. log_since and console_events: the lines celld logged since the last
# offset, celld's WARN and ERROR lines among them counted by celld's own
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
head -n 2 "$work/celld.log" | wc -c > "$work/at"
counted() { bash -c '. "$1"; log_since "$2" "$3" | console_events "$4"' _ "$CONSOLE_SH" "$1" "$2" "$work/names"; }
sorted() { printf '%s' "$1" | python3 -I -c 'import json, sys; print(json.dumps(json.load(sys.stdin), sort_keys=True, separators=(",", ":")))'; }
got=$(counted "$work/celld.log" "$work/at")
want='{"app.error":1,"app.warn":1,"cell_failed":1,"lease_renewal_slow":1,"other":2}'
[ "$(sorted "$got")" = "$want" ] || fail "the counts from the offset: $got, not $want"
case "$got" in *"${CANARY,,}"*|*"$CANARY"*) fail "the counts carry no line's text: $got" ;; esac
[ "$(cat "$work/at")" = "$(stat -c %s "$work/celld.log")" ] || fail "the offset moved to the log's end: $(cat "$work/at")"
ok "log_since and console_events: celld's own event names, other, and a cell's levels counted from the offset; no line's text; the offset at the end"
# a line still being written is neither counted nor passed: the next time
# reads it whole
end=$(cat "$work/at")
printf '2026-12-11T10:00:08.000000Z  WARN celld::fleet: lease slow' >> "$work/celld.log"
got=$(counted "$work/celld.log" "$work/at")
[ "$got" = "{}" ] && [ "$(cat "$work/at")" = "$end" ] || fail "a half-written line waits: $got, offset $(cat "$work/at") (was $end)"
printf ' event="lease_renewal_slow" ms=901\n' >> "$work/celld.log"
got=$(counted "$work/celld.log" "$work/at")
[ "$got" = '{"lease_renewal_slow":1}' ] && [ "$(cat "$work/at")" = "$(stat -c %s "$work/celld.log")" ] || fail "the line, once whole, is counted once: $got, offset $(cat "$work/at")"
ok "a line half-written when read is counted once, whole, the next time"
got=$(counted "$work/none.log" "$work/at0")
[ "$got" = "{}" ] && [ "$(cat "$work/at0")" = 0 ] || fail "no log, no counts: $got"
ok "a log not there yet: {}"
# as entry.sh runs them (set -euo pipefail): a log not written yet (the
# bridge's, in a home with no engine) neither stops the script nor moves
# its offset
got=$(bash -c 'set -euo pipefail; . "$1"; log_mark "$2" "$3"; log_since "$2" "$3" > /dev/null; echo went on' _ "$CONSOLE_SH" "$work/never.log" "$work/never-at" 2>&1 || true)
[ "$got" = "went on" ] && [ "$(cat "$work/never-at" 2>/dev/null)" = 0 ] || fail "a log not written yet, under entry.sh's set -euo pipefail: '$got', offset '$(cat "$work/never-at" 2>/dev/null)'"
ok "a log not written yet (the bridge's, in a home with no engine) stops nothing under entry.sh's set -euo pipefail; its offset 0"
# log_mark, as entry.sh starts counting: where the whole lines end, so a
# line half-written then counts, whole, in the first minute's
printf '2026-12-11T10:00:09.000000Z  WARN celld::fleet: before the mark event="cell_failed"\n2026-12-11T10:00:10.000000Z  WARN celld::fleet: written as the mark is' > "$work/marked.log"
bash -c '. "$1"; log_mark "$2" "$3"' _ "$CONSOLE_SH" "$work/marked.log" "$work/mark"
[ "$(cat "$work/mark")" = "$(head -n 1 "$work/marked.log" | wc -c)" ] || fail "the mark is where the whole lines end: $(cat "$work/mark")"
printf ' event="lease_renewal_slow"\n' >> "$work/marked.log"
got=$(counted "$work/marked.log" "$work/mark")
[ "$got" = '{"lease_renewal_slow":1}' ] || fail "the line half-written at the mark counts, whole, once, and the line before it not at all: $got"
ok "log_mark: counting starts where the whole lines end; a line half-written then counts, whole, once"

# 5. console_leave: this script's lines to a tmpfs's file from here on,
# the disk's file kept, and nothing of the script's left open on it.
mkdir -p "$work/l"
bash -c '
    set -euo pipefail
    . "$1"
    console_open "$2/boot.log"
    console_move "$2/home.log"
    echo "on the disk"
    console_leave "$2/stop.log"
    echo "after leaving the disk"
    say stopped
    ls -l /proc/$$/fd | grep -c "$2/home.log" || true
' _ "$CONSOLE_SH" "$work/l" > "$work/console" 2>&1
[ "$(cat "$work/console")" = "home: stopped" ] || fail "after leaving, the console holds say's lines alone: $(cat "$work/console")"
[ "$(cat "$work/l/home.log")" = "on the disk" ] || fail "the disk's file is kept as it was: $(cat "$work/l/home.log")"
[ "$(cat "$work/l/stop.log")" = "$(printf 'after leaving the disk\n0')" ] || fail "later lines are in the tmpfs's file, and the script holds the disk's file no more: $(cat "$work/l/stop.log")"
ok "console_leave: later lines in the tmpfs's file, the disk's kept and no longer held"

# 6. entry.sh, as written: it says through console.sh alone (no `>&3` of
# its own, no tee to the console), opens the console before its first
# word, and starts every service with fd 3 closed.
grep -nE '>&3|\btee\b' "$ENTRY_SH" && fail "$ENTRY_SH writes to the console other than through say"
first_say=$(grep -nE '^\s*say ' "$ENTRY_SH" | head -n 1 | cut -d: -f1)
opened=$(grep -nE '^\s*console_open ' "$ENTRY_SH" | head -n 1 | cut -d: -f1)
[ -n "$opened" ] && [ "$opened" -lt "$first_say" ] || fail "$ENTRY_SH opens the console (line ${opened:-none}) before its first say (line $first_say)"
open_services=$(grep -nE '&$' "$ENTRY_SH" | grep -vE '&&$|\) &$|^[0-9]+:\s*caddy_run( --watch)? &$|3>&-' || true)
[ -z "$open_services" ] || fail "every service $ENTRY_SH starts has fd 3 closed; these don't: $open_services"
grep -qE 'caddy_run\(\) \{.*3>&-' "$ENTRY_SH" || fail "caddy_run closes fd 3"
ok "entry.sh says through console.sh alone, opens it first, and starts each service with fd 3 closed"
