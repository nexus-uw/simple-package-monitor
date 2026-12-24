#!/usr/bin/env bash
# Install spm-agent in a Debian or Ubuntu container and check the user,
# config mode, unit files, and that the timer is not enabled. Then purge.
#
# Usage: scripts/package-smoke.sh path/to/spm-agent_amd64.deb debian:12
# CONTAINER_RUNTIME selects docker (default) or podman.
set -euo pipefail

deb=$(realpath "${1:?path to .deb}")
image=${2:?image}
runtime=${CONTAINER_RUNTIME:-docker}
cmd=()
extra=()
case "$runtime" in
  podman)
    if [[ $(id -u) -ne 0 ]]; then
      cmd=(sudo -n podman)
    else
      cmd=(podman)
    fi
    extra=(--cgroup-manager=cgroupfs --network=host)
    ;;
  *)
    cmd=("$runtime")
    ;;
esac

echo "== package $image =="
"${cmd[@]}" run --rm "${extra[@]}" -v "${deb}:/pkg/spm-agent.deb:ro" "$image" /bin/sh -c '
set -eu
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y /pkg/spm-agent.deb

id spm >/dev/null
entry=$(getent passwd spm)
shell=${entry##*:}
home=$(printf "%s" "$entry" | cut -d: -f6)
case "$shell" in
  */nologin|*/false) ;;
  *) echo "spm shell is $shell" >&2; exit 1 ;;
esac
if [ "$home" != /nonexistent ]; then
  echo "spm home is $home" >&2
  exit 1
fi
if [ -d "$home" ]; then
  echo "spm home directory exists" >&2
  exit 1
fi

mode=$(stat -c %a /etc/spm/agent.conf)
owner=$(stat -c %U:%G /etc/spm/agent.conf)
if [ "$mode" != 640 ] || [ "$owner" != root:spm ]; then
  echo "config is $mode $owner" >&2
  exit 1
fi
dmode=$(stat -c %a /etc/spm)
downer=$(stat -c %U:%G /etc/spm)
if [ "$dmode" != 750 ] || [ "$downer" != root:spm ]; then
  echo "config dir is $dmode $downer" >&2
  exit 1
fi
if [ "$(stat -c %a /usr/bin/spm-agent)" != 755 ]; then
  echo "binary mode is not 755" >&2
  exit 1
fi

test -f /usr/lib/systemd/system/spm-agent.service
test -f /usr/lib/systemd/system/spm-agent.timer
test -f /usr/lib/systemd/system/spm-agent-boot.timer
if [ -e /etc/systemd/system/timers.target.wants/spm-agent.timer ] || [ -e /etc/systemd/system/multi-user.target.wants/spm-agent.timer ]; then
  echo "timer is enabled" >&2
  exit 1
fi
if [ -e /etc/systemd/system/timers.target.wants/spm-agent-boot.timer ]; then
  echo "boot timer is enabled" >&2
  exit 1
fi
grep -q "^OnBootSec=2min" /usr/lib/systemd/system/spm-agent-boot.timer
grep -q "^Unit=spm-agent.service" /usr/lib/systemd/system/spm-agent-boot.timer
grep -q "^NoNewPrivileges=yes" /usr/lib/systemd/system/spm-agent.service
grep -q "^ProtectSystem=strict" /usr/lib/systemd/system/spm-agent.service
grep -q "^ProtectHome=yes" /usr/lib/systemd/system/spm-agent.service
grep -q "^PrivateTmp=yes" /usr/lib/systemd/system/spm-agent.service
grep -q "^CapabilityBoundingSet=$" /usr/lib/systemd/system/spm-agent.service
grep -q "^RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX" /usr/lib/systemd/system/spm-agent.service
grep -q "^SystemCallFilter=@system-service" /usr/lib/systemd/system/spm-agent.service
grep -q "^MemoryDenyWriteExecute=yes" /usr/lib/systemd/system/spm-agent.service
grep -q "^OnCalendar=\*-\*-\* 00/6:00:00" /usr/lib/systemd/system/spm-agent.timer
grep -q "^RandomizedDelaySec=30min" /usr/lib/systemd/system/spm-agent.timer
grep -q "^Persistent=true" /usr/lib/systemd/system/spm-agent.timer
test -f /etc/apparmor.d/spm-agent
if [ "$(stat -c %a /etc/apparmor.d/spm-agent)" != 644 ]; then
  echo "apparmor profile mode is not 644" >&2
  exit 1
fi
grep -q "^AppArmorProfile=-spm-agent" /usr/lib/systemd/system/spm-agent.service
grep -q "^disable spm-agent.timer" /usr/lib/systemd/system-preset/50-spm-agent.preset
grep -q "^disable spm-agent-boot.timer" /usr/lib/systemd/system-preset/50-spm-agent.preset

su -s /bin/sh spm -c "/usr/bin/spm-agent --dump" > /tmp/report.json
check_report() {
  grep -q "$1" /tmp/report.json || { echo "report.json is missing $2" >&2; cat /tmp/report.json >&2; exit 1; }
}
check_report "\"schema_version\": 1" "schema_version 1"
check_report "\"pending_count\":" pending_count
check_report "\"packages\":" packages
# held_back is a field of each package, so it is absent when nothing is pending.
if ! grep -q "\"pending_count\": 0," /tmp/report.json; then
  check_report "\"held_back\":" held_back
fi

apt-get purge -y spm-agent
if getent passwd spm >/dev/null 2>&1; then
  echo "spm user remains after purge" >&2
  exit 1
fi
if [ -e /etc/spm/agent.conf ] || [ -e /usr/bin/spm-agent ]; then
  echo "files remain after purge" >&2
  exit 1
fi
echo "ok"
'
