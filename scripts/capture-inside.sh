#!/bin/sh
# Build a tiny local apt repository and print `apt-get -s upgrade` on stdout.
# Release Label, Version, and Suite are supplied by the caller so the Inst
# lines match that distro's real updates and security archives.
# Everything except the final simulation goes to stderr.
set -eu
export DEBIAN_FRONTEND=noninteractive
export LC_ALL=C
export LANG=C

apt-get update -qq >&2
apt-get install -y -qq dpkg-dev >&2

make_deb() {
  name=$1
  ver=$2
  out=$3
  work=$(mktemp -d)
  mkdir -p "$work/DEBIAN"
  cat >"$work/DEBIAN/control" <<EOF
Package: ${name}
Version: ${ver}
Section: misc
Priority: optional
Architecture: all
Maintainer: spm fixture <fixture@example.invalid>
Description: fixture package for spm parser tests
EOF
  dpkg-deb --build "$work" "$out" >&2
  rm -rf "$work"
}

# write_repo ROOT DIST SUITE LABEL VERSION CODENAME ORIGIN
# Scans ROOT/pool, which the caller filled.
write_repo() {
  root=$1
  dist=$2
  suite=$3
  label=$4
  version=$5
  codename=$6
  origin=$7
  bindir="$root/dists/$dist/main/binary-all"
  mkdir -p "$bindir"
  (cd "$root" && dpkg-scanpackages -m pool /dev/null >"$bindir/Packages") >&2
  size=$(wc -c <"$bindir/Packages" | tr -d ' ')
  md5=$(md5sum "$bindir/Packages") || exit 1
  md5=${md5%% *}
  sha=$(sha256sum "$bindir/Packages") || exit 1
  sha=${sha%% *}
  cat >"$root/dists/$dist/Release" <<EOF
Origin: ${origin}
Label: ${label}
Suite: ${suite}
Version: ${version}
Codename: ${codename}
Architectures: all amd64
Components: main
Date: Thu, 10 Dec 2026 00:00:00 +0000
MD5Sum:
 ${md5} ${size} main/binary-all/Packages
SHA256:
 ${sha} ${size} main/binary-all/Packages
EOF
}

reset_sources() {
  rm -f /etc/apt/sources.list
  rm -f /etc/apt/sources.list.d/*
  rm -rf /var/lib/apt/lists/*
  mkdir -p /var/lib/apt/lists/partial /etc/apt/sources.list.d
}

workdir=$(mktemp -d)
make_deb spm-fixture-sec 1.0 "$workdir/sec-1.0.deb"
make_deb spm-fixture-other 1.0 "$workdir/other-1.0.deb"
make_deb spm-fixture-sec 1.1 "$workdir/sec-1.1.deb"
make_deb spm-fixture-other 1.1 "$workdir/other-1.1.deb"

base=/opt/spm-base
upd=/opt/spm-updates
sec=/opt/spm-security
rm -rf "$base" "$upd" "$sec"
mkdir -p "$base/pool" "$upd/pool" "$sec/pool"
cp "$workdir/sec-1.0.deb" "$workdir/other-1.0.deb" "$base/pool/"
cp "$workdir/other-1.1.deb" "$upd/pool/"
cp "$workdir/sec-1.1.deb" "$sec/pool/"

write_repo "$base" "$BASE_DIST" "$BASE_SUITE" "$BASE_LABEL" "$BASE_VERSION" "$BASE_CODENAME" "$BASE_ORIGIN"
write_repo "$upd" "$UPD_DIST" "$UPD_SUITE" "$UPD_LABEL" "$UPD_VERSION" "$UPD_CODENAME" "$UPD_ORIGIN"
write_repo "$sec" "$SEC_DIST" "$SEC_SUITE" "$SEC_LABEL" "$SEC_VERSION" "$SEC_CODENAME" "$SEC_ORIGIN"

reset_sources
cat >/etc/apt/sources.list <<EOF
deb [trusted=yes] file:${base} ${BASE_DIST} main
EOF
apt-get update -qq >&2
apt-get install -y -qq spm-fixture-sec=1.0 spm-fixture-other=1.0 >&2

cat >/etc/apt/sources.list <<EOF
deb [trusted=yes] file:${base} ${BASE_DIST} main
deb [trusted=yes] file:${upd} ${UPD_DIST} main
deb [trusted=yes] file:${sec} ${SEC_DIST} main
EOF
rm -rf /var/lib/apt/lists/*
mkdir -p /var/lib/apt/lists/partial
apt-get update -qq >&2

if ! id spm >/dev/null 2>&1; then
  useradd --system --create-home --shell /bin/sh spm
fi
echo "APT_VERSION=$(apt-get --version | head -n 1)" >&2
su -s /bin/sh spm -c 'LC_ALL=C LANG=C apt-get -s -o Debug::NoLocking=true -o APT::Get::Show-User-Simulation-Note=false upgrade'
