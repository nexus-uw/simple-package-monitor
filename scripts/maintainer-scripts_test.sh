#!/bin/sh
# Behavioral tests for the spm-agent maintainer scripts.
#
# Each case runs packaging/debian/postinst or prerm as root inside a private
# mount namespace with tmpfs overlaid on /etc and /run, so the host is not
# touched. systemctl and systemd-run are stubs that log their arguments.
# Needs passwordless sudo for the mount namespace; skipped otherwise.
set -eu

root=$(CDPATH= cd -- "$(dirname "$0")/.." && pwd)

# Always re-exec inside a fresh mount namespace, even when already root, so
# the tmpfs mounts below can never hide the real /etc or /run.
if [ -z "${SPM_MAINTAINER_TEST_NS:-}" ]; then
	if ! command -v unshare >/dev/null 2>&1; then
		echo "skip: unshare not installed" >&2
		exit 0
	elif [ "$(id -u)" = 0 ] && unshare -m true 2>/dev/null; then
		SPM_MAINTAINER_TEST_NS=1 exec unshare -m "$0" "$@"
	elif [ "$(id -u)" != 0 ] && command -v sudo >/dev/null 2>&1 && sudo -n unshare -m true 2>/dev/null; then
		exec sudo -n env SPM_MAINTAINER_TEST_NS=1 unshare -m "$0" "$@"
	fi
	echo "skip: need root in a private mount namespace (sudo -n unshare -m)" >&2
	exit 0
fi
if [ ! -e /proc/mounts ] || ! mount -t tmpfs none /etc 2>/dev/null; then
	echo "skip: not in a private mount namespace" >&2
	exit 0
fi
mount -t tmpfs none /run
# /etc is hidden by the tmpfs, including /etc/alternatives/awk.
mkdir -p /etc/alternatives
for a in /usr/bin/mawk /usr/bin/gawk /usr/bin/original-awk; do
	if [ -x "$a" ]; then ln -s "$a" /etc/alternatives/awk; break; fi
done

work=$(mktemp -d)
stub=$work/bin
log=$work/calls
mkdir -p "$stub" /etc/spm

# Stubs. systemctl is-enabled succeeds when $work/timer-enabled exists.
for c in addgroup adduser apparmor_parser chown; do
	printf '#!/bin/sh\nexit 0\n' >"$stub/$c"
done
cat >"$stub/getent" <<'EOF'
#!/bin/sh
exit 0
EOF
cat >"$stub/systemctl" <<EOF
#!/bin/sh
echo "systemctl \$*" >>"$log"
if [ "\$1" = is-enabled ]; then
	[ -e "$work/timer-enabled" ] && exit 0
	exit 1
fi
exit 0
EOF
cat >"$stub/systemd-run" <<EOF
#!/bin/sh
echo "systemd-run \$*" >>"$log"
exit 0
EOF
chmod 0755 "$stub"/*
# Tools the maintainer scripts and checks use, without systemd-run, so a
# case can hide systemd-run by removing the stub.
tools=$work/tools
mkdir -p "$tools"
for c in sh dash awk cat grep mkdir rm mv chmod stat touch ls; do
	p=$(command -v "$c") || continue
	ln -s "$p" "$tools/$c"
done
PATH="$stub:$tools"
export PATH

fail() {
	echo "FAIL: $*" >&2
	echo "--- calls" >&2
	cat "$log" >&2 2>/dev/null || true
	exit 1
}
expect() {
	grep -qxF -- "$1" "$log" || fail "missing call: $1"
}
reject() {
	if grep -qF -- "$1" "$log"; then fail "unexpected call containing: $1"; fi
}
reset() {
	: >"$log"
	rm -rf /run/systemd
	rm -f "$work/timer-enabled"
}
enrolled_conf() {
	printf '# comment\nserver_url = https://spm.example.com\ntoken = abc123\n' >/etc/spm/agent.conf
}
unenrolled_conf() {
	printf 'server_url = https://spm.example.com\ntoken =\n' >/etc/spm/agent.conf
}
systemd_running() {
	mkdir -p /run/systemd/system
}
postinst() {
	sh "$root/packaging/debian/postinst" "$@" >/dev/null 2>"$work/stderr" || fail "postinst $* exited $?"
}
prerm() {
	sh "$root/packaging/debian/prerm" "$@" >/dev/null 2>"$work/stderr" || fail "prerm $* exited $?"
}

boot_enable="systemctl enable spm-agent-boot.timer"
upgrade_run="systemd-run --quiet --collect --no-block --on-active=1min --timer-property=AccuracySec=5s --unit=spm-agent-postupgrade systemctl start --no-block spm-agent.service"

# 1. Upgrade of an enrolled host with the timer enabled.
reset; systemd_running; touch "$work/timer-enabled"; enrolled_conf
postinst configure 0.1.0
expect "systemctl try-restart spm-agent.timer"
expect "$boot_enable"
expect "systemctl stop spm-agent-postupgrade.timer"
expect "$upgrade_run"
reject "--now spm-agent-boot.timer"

# 2. Upgrade of an enrolled host whose timer was disabled: re-enabled.
reset; systemd_running; enrolled_conf
postinst configure 0.1.0
expect "systemctl enable --now spm-agent.timer"
expect "$boot_enable"
expect "$upgrade_run"

# 3. First install, not enrolled: nothing is enabled or scheduled.
reset; systemd_running; unenrolled_conf
postinst configure
reject "spm-agent-boot.timer"
reject "systemd-run"
reject "start --no-block spm-agent.service"

# 4. Reinstall after remove, config kept with a token: treated as enrolled.
reset; systemd_running; enrolled_conf
postinst configure
expect "$boot_enable"
expect "$upgrade_run"

# 5. Enrolled, but systemd is not running (container or chroot).
reset; enrolled_conf
postinst configure 0.1.0
reject "systemctl"
reject "systemd-run"

# 6. Enrolled, systemd-run missing: start the report service directly.
reset; systemd_running; touch "$work/timer-enabled"; enrolled_conf
rm -f "$stub/systemd-run"
PATH="$stub:$tools" postinst configure 0.1.0
printf '#!/bin/sh\necho "systemd-run $*" >>"%s"\nexit 0\n' "$log" >"$stub/systemd-run"
chmod 0755 "$stub/systemd-run"
expect "$boot_enable"
expect "systemctl start --no-block spm-agent.service"

# 7. Scheduling fails: configure still succeeds.
reset; systemd_running; touch "$work/timer-enabled"; enrolled_conf
printf '#!/bin/sh\necho "systemd-run $*" >>"%s"\nexit 1\n' "$log" >"$stub/systemd-run"
postinst configure 0.1.0
expect "$upgrade_run"

# 8. Upgrade does not disable timers in prerm.
reset; systemd_running
prerm upgrade 0.2.0
reject "disable"

# 9. Remove disables both timers and cancels a pending post-upgrade report.
reset; systemd_running
prerm remove
expect "systemctl disable --now spm-agent.timer"
expect "systemctl disable --now spm-agent-boot.timer"
expect "systemctl stop spm-agent-postupgrade.timer spm-agent-postupgrade.service"

echo "ok maintainer scripts"
