#!/usr/bin/env bash
# The parent's front door for several homes (docs/nitro-home.md, "A home
# asleep"), as root:
#
#   sudo ./home-door.sh <nitro-home-door>
#
# Installs the door (a slot's build of it, home-stage.sh) and its unit, and
# runs it in place of the HAProxy router before it (home-router.sh, retired
# with this). A door already running the same binary only reads the homes'
# confs again (a reload: SIGHUP), so a new home is reached from its first
# start. Homes behind it are disabled at boot: the door starts each one
# when a connection or its next wake entry needs it.
set -euo pipefail
[ "$(id -u)" = 0 ] || { echo "home-door: run as root" >&2; exit 1; }
here=$(dirname "$(realpath "$0")")
bin=$(realpath "${1:?the nitro-home-door to install}")
changed=false
cmp -s "$bin" /usr/local/bin/nitro-home-door || { install -m 0755 "$bin" /usr/local/bin/nitro-home-door.new && mv -T /usr/local/bin/nitro-home-door.new /usr/local/bin/nitro-home-door; changed=true; }
cmp -s "$here/nitro-home-door.service" /etc/systemd/system/nitro-home-door.service || { install -m 0644 "$here/nitro-home-door.service" /etc/systemd/system/nitro-home-door.service; systemctl daemon-reload; changed=true; }
if systemctl is-enabled -q haproxy 2>/dev/null || systemctl is-active -q haproxy; then
    systemctl disable -q --now haproxy
    changed=true
fi
for conf in /var/lib/nitro-home/homes/*/current/home.json; do
    [ -e "$conf" ] || continue
    unit="nitro-home@$(basename "$(dirname "$(dirname "$conf")")")"
    ! systemctl is-enabled -q "$unit" 2>/dev/null || systemctl disable -q "$unit"
done
systemctl enable -q nitro-home-door
if $changed || ! systemctl is-active -q nitro-home-door; then
    systemctl restart nitro-home-door
else
    systemctl reload nitro-home-door
fi
echo "home-door: $(systemctl is-active nitro-home-door)" >&2
