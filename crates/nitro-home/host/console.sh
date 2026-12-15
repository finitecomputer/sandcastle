# The home's console (docs/nitro-home.md, "Logs and numbers"), sourced by
# entry.sh. The workload's stdout and stderr are the parent's: sandcastle's
# guest sends each of their lines to the launcher. So the console carries
# boot steps and counts alone, each a `say`, and every other line, a
# program's own words included, goes to a file inside the home: a tmpfs
# until the data disk opens (console_open), then the disk (console_move).
#
# A program started here gets the file, never the console: fd 3 is the
# console, and each service entry.sh starts closes it (`3>&-`).

# console_open <file>: the console kept as fd 3; stdout and stderr, and so
# every program's, to <file> from here on. Fails, opening nothing, if
# <file> can't be written.
console_open() {
    : >> "$1" || return 1
    exec 3>&1
    exec >> "$1" 2>&1
    CONSOLE_LOG=$1
}

# console_move <file>: what <file>'s predecessor held, then everything from
# here on, in <file> (the data disk's, once it is open).
console_move() {
    [ -z "${CONSOLE_LOG:-}" ] || cat "$CONSOLE_LOG" >> "$1"
    exec >> "$1" 2>&1
    [ -z "${CONSOLE_LOG:-}" ] || rm -f "$CONSOLE_LOG"
    CONSOLE_LOG=$1
}

# console_leave <file>: stdout and stderr to <file> (a tmpfs's) from here
# on, the file before it kept as it is: so this script holds nothing open
# on the data disk as it closes it.
console_leave() {
    exec >> "$1" 2>&1
    CONSOLE_LOG=$1
}

# say <words>: one boot step or count on the console. Only ever this
# script's own words: a name, path or message of anyone's never goes here.
say() { echo "home: $*" >&3; }

# log_since <log> <offset file>: the whole lines <log> gained since the
# byte <offset file> holds (0 if none), and the offset moved past them
# alone: what the log held when asked, and of that its complete lines, so
# a line still being written is read whole the next time.
log_since() {
    local at size
    at=$(cat "$2" 2>/dev/null || echo 0)
    # a log not written yet (the bridge's, in a home with no engine) holds
    # nothing: its offset kept, and nothing fails under entry.sh's
    # `set -euo pipefail`, where reading it would stop the home
    [ -e "$1" ] || { echo "$at" > "$2"; return 0; }
    size=$(stat -c %s "$1" 2>/dev/null || echo 0)
    [ "$size" -ge "$at" ] || at=0
    tail -c +"$(( at + 1 ))" "$1" 2>/dev/null | head -c "$(( size - at ))" | LC_ALL=C awk -v n="$(( size - at ))" -v at="$at" -v off="$2" '
        NR > 1 { print prev }
        { prev = $0; used += length($0) + 1 }
        END {
            if (NR > 0 && used == n) print prev
            else if (NR > 0) used -= length(prev) + 1
            printf "%.0f\n", at + used > off
        }'
}

# log_mark <log> <offset file>: the offset set where the log's whole
# lines end now, so a line still being written counts, whole, in the
# first log_since (it reads at most the log's last MiB).
log_mark() {
    local size
    size=$(stat -c %s "$1" 2>/dev/null || echo 0)
    echo $(( size > 1048576 ? size - 1048576 : 0 )) > "$2"
    log_since "$1" "$2" > /dev/null
}

# console_events <celld's event names>: the WARN and ERROR lines of
# celld's log on stdin, counted, as a JSON object.
#
# - celld's own lines by their event, when it is one of celld's own event
#   names (the list home-build.sh takes from celld's source at its pin);
#   any other is `other`. A line's text is never what is counted, so a
#   message that carries someone's words names nothing here.
# - a cell's console lines that celld logs as errors and warnings (at INFO
#   under `cell_console`, `ERROR ` or `WARN ` before their words) as
#   `app.error` and `app.warn`, how many alone.
#
# celld's lines are tracing's: `<time> <LEVEL> <target>: <message> <fields>`,
# with no spans, so the level and target are where awk reads them.
console_events() {
    awk -v names="$1" '
        BEGIN { while ((getline n < names) > 0) known[n] = 1 }
        $3 == "cell_console:" && $2 == "INFO" {
            if ($4 == "ERROR") seen["app.error"]++
            else if ($4 == "WARN") seen["app.warn"]++
            next
        }
        $2 == "WARN" || $2 == "ERROR" {
            e = "other"
            if (match($0, /event="[a-z0-9_.-]+"/)) {
                n = substr($0, RSTART + 7, RLENGTH - 8)
                if (n in known) e = n
            }
            seen[e]++
        }
        END {
            printf "{"
            sep = ""
            for (e in seen) { printf "%s\"%s\":%d", sep, e, seen[e]; sep = "," }
            printf "}"
        }'
}
