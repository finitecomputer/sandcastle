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
# every program's, to <file> from here on.
console_open() {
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

# say <words>: one boot step or count on the console. Only ever this
# script's own words: a name, path or message of anyone's never goes here.
say() { echo "home: $*" >&3; }

# console_events <celld log> <from byte> <celld's event names>: the WARN and
# ERROR lines celld logged from <from> on, counted, as a JSON object.
#
# - celld's own lines by their event, when it is one of celld's own event
#   names (the list home-build.sh takes from celld's source at its pin);
#   any other is `other`. A line's text is never what is counted, so a
#   message that carries someone's words names nothing here.
# - a cell's console.warn and console.error lines (celld logs them at INFO
#   under `cell_console`, their words after the level) as `app.warn` and
#   `app.error`, how many alone.
#
# celld's lines are tracing's: `<time> <LEVEL> <target>: <message> <fields>`,
# with no spans, so the level and target are where awk reads them.
console_events() {
    tail -c +"$(( $2 + 1 ))" "$1" 2>/dev/null | awk -v names="$3" '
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
