#!/bin/sh
# Build a throwaway repository with a temporary key. The key never leaves this script's temp dir.
set -eu

root=$(CDPATH= cd -- "$(dirname "$0")/.." && pwd)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

for arch in amd64 arm64; do
	stage=$tmp/pkg-$arch
	mkdir -p "$stage/DEBIAN"
	cat > "$stage/DEBIAN/control" <<EOF
Package: spm-agent
Version: 0.0.0-test
Architecture: $arch
Maintainer: spm test <spm-test@example.com>
Description: test package
EOF
	mkdir -p "$stage/usr/share/doc/spm-agent"
	echo test > "$stage/usr/share/doc/spm-agent/readme"
	dpkg-deb --build "$stage" "$tmp/spm-agent_0.0.0-test_$arch.deb" >/dev/null
done

export GNUPGHOME=$tmp/gnupg
mkdir -p "$GNUPGHOME"
chmod 700 "$GNUPGHOME"
gpg --batch --pinentry-mode loopback --passphrase '' \
	--quick-gen-key 'spm test <spm-test@example.com>' ed25519 sign never >/dev/null
gpg --batch --pinentry-mode loopback --passphrase '' \
	--export-secret-keys --armor > "$tmp/key.asc"

if grep -q "BEGIN PGP PRIVATE KEY BLOCK" "$tmp/key.asc"; then
	:
else
	echo "test key was not exported" >&2
	exit 1
fi

out=$tmp/apt
env -u GNUPGHOME \
	SPM_APT_SIGNING_KEY="$(cat "$tmp/key.asc")" \
	sh "$root/scripts/apt-repo.sh" "$tmp" "$out"

if grep -R -q "BEGIN PGP PRIVATE KEY BLOCK" "$out"; then
	echo "private key leaked into $out" >&2
	exit 1
fi

verify=$tmp/verify
mkdir -p "$verify"
chmod 700 "$verify"
GNUPGHOME=$verify gpg --batch --import "$out/spm-archive.gpg" >/dev/null
GNUPGHOME=$verify gpg --batch --verify "$out/dists/master/InRelease" >/dev/null
GNUPGHOME=$verify gpg --batch --verify "$out/dists/master/Release.gpg" "$out/dists/master/Release" >/dev/null

pkg=$out/dists/master/main/binary-amd64/Packages
grep -q 'Package: spm-agent' "$pkg"
grep -q 'Version: 0.0.0-test' "$pkg"
file=$(awk '/^Filename: / { print $2; exit }' "$pkg")
test -f "$out/$file"
want=$(sha256sum "$out/$file" | awk '{ print $1 }')
got=$(awk '/^SHA256: / { print $2; exit }' "$pkg")
test "$want" = "$got"

if env -u SPM_APT_SIGNING_KEY -u SPM_APT_SIGNING_KEY_FILE \
	sh "$root/scripts/apt-repo.sh" "$tmp" "$tmp/no-key" 2>"$tmp/err"; then
	echo "missing key should fail" >&2
	exit 1
fi
grep -q "SPM_APT_SIGNING_KEY is unset" "$tmp/err"

if SPM_APT_SIGNING_KEY="$(cat "$tmp/key.asc")" SPM_APT_REPO_URL=http://example/apt \
	sh "$root/scripts/apt-repo.sh" "$tmp" "$tmp/http" 2>"$tmp/err"; then
	echo "http URL should fail" >&2
	exit 1
fi
grep -q "must be https" "$tmp/err"

echo "apt-repo ok"
