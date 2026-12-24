#!/usr/bin/env bash
# Build an spm-agent .deb for one architecture. The matching static binary
# must already be at bin/spm-agent. Uses dpkg-deb, not a third-party packager.
set -euo pipefail

arch=${1:?architecture, amd64 or arm64}
version=${VERSION:-0.1.0}
case "$arch" in
  amd64) machine=x86-64 ;;
  arm64) machine=aarch64 ;;
  *)
    echo "unsupported architecture $arch" >&2
    exit 1
    ;;
esac

root=$(cd "$(dirname "$0")/.." && pwd)
bin="$root/bin/spm-agent"
if [[ ! -x "$bin" ]]; then
  echo "missing $bin; run make build-agent GOARCH=$arch" >&2
  exit 1
fi
if ! file -b "$bin" | grep -q "$machine"; then
  echo "$bin is not a $arch binary" >&2
  file -b "$bin" >&2
  exit 1
fi

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
pkg="$work/root"
mkdir -p \
  "$pkg/usr/bin" \
  "$pkg/usr/lib/systemd/system" \
  "$pkg/usr/lib/systemd/system-preset" \
  "$pkg/etc/spm" \
  "$pkg/etc/apparmor.d" \
  "$pkg/usr/share/doc/spm-agent" \
  "$pkg/DEBIAN"

install -m 0755 "$bin" "$pkg/usr/bin/spm-agent"
install -m 0644 "$root/packaging/systemd/spm-agent.service" "$pkg/usr/lib/systemd/system/spm-agent.service"
install -m 0644 "$root/packaging/systemd/spm-agent.timer" "$pkg/usr/lib/systemd/system/spm-agent.timer"
install -m 0644 "$root/packaging/systemd/spm-agent-boot.timer" "$pkg/usr/lib/systemd/system/spm-agent-boot.timer"
install -m 0644 "$root/packaging/systemd/50-spm-agent.preset" "$pkg/usr/lib/systemd/system-preset/50-spm-agent.preset"
chmod 0750 "$pkg/etc/spm"
install -m 0644 "$root/packaging/apparmor/spm-agent" "$pkg/etc/apparmor.d/spm-agent"
install -m 0640 "$root/packaging/agent.conf" "$pkg/etc/spm/agent.conf"
install -m 0644 "$root/packaging/copyright" "$pkg/usr/share/doc/spm-agent/copyright"
install -D -m 0644 "$root/packaging/lintian-overrides" "$pkg/usr/share/lintian/overrides/spm-agent"
changelog="$work/changelog"
cat >"$changelog" <<EOF
spm-agent (${version}) unstable; urgency=medium

  * Read-only Debian/Ubuntu package status agent.

 -- Simon Ramsay <nexus-uw@users.noreply.github.com>  Thu, 10 Dec 2026 00:00:00 +0000
EOF
# A hyphen makes Debian treat the version as non-native (upstream-revision),
# which is what 0.0.0-dev+<sha> looks like. Native versions use changelog.gz.
changelog_name=changelog.gz
case "$version" in
  *-*) changelog_name=changelog.Debian.gz ;;
esac
gzip -n -9 -c "$changelog" >"$pkg/usr/share/doc/spm-agent/$changelog_name"
chmod 0644 "$pkg/usr/share/doc/spm-agent/$changelog_name"
install -m 0755 "$root/packaging/debian/postinst" "$pkg/DEBIAN/postinst"
install -m 0755 "$root/packaging/debian/prerm" "$pkg/DEBIAN/prerm"
install -m 0755 "$root/packaging/debian/postrm" "$pkg/DEBIAN/postrm"
printf '%s\n' /etc/spm/agent.conf /etc/apparmor.d/spm-agent >"$pkg/DEBIAN/conffiles"

size=$(du -sk "$pkg/usr" "$pkg/etc" | awk '{s += $1} END {print s}')
sed -e "s/@VERSION@/${version}/g" -e "s/@ARCH@/${arch}/g" -e "s/@SIZE@/${size}/g" \
  "$root/packaging/debian/control" >"$pkg/DEBIAN/control"

mkdir -p "$root/dist"
out="$root/dist/spm-agent_${version}_${arch}.deb"
dpkg-deb --root-owner-group --build "$pkg" "$out" >/dev/null
echo "$out"
