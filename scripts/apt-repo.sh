#!/bin/sh
# Build a signed apt repository from .deb files.
#
# The private key is read from SPM_APT_SIGNING_KEY (armored) or
# SPM_APT_SIGNING_KEY_FILE. An optional passphrase is
# SPM_APT_SIGNING_PASSPHRASE. Nothing in this script prints the key.
# The output contains only the public archive key, the packages, and
# the signed Release files.
set -eu

if [ "$#" -ne 2 ]; then
	echo "usage: apt-repo.sh DEB_DIR OUT_DIR" >&2
	exit 2
fi

deb_dir=$1
out=$2

if [ ! -d "$deb_dir" ]; then
	echo "apt-repo: deb directory not found" >&2
	exit 1
fi

debs=$(find "$deb_dir" -maxdepth 1 -type f -name '*.deb' | sort)
if [ -z "$debs" ]; then
	echo "apt-repo: no .deb files" >&2
	exit 1
fi

if [ -z "${SPM_APT_SIGNING_KEY:-}" ] && [ -z "${SPM_APT_SIGNING_KEY_FILE:-}" ]; then
	echo "apt-repo: SPM_APT_SIGNING_KEY is unset" >&2
	exit 1
fi

case ${SPM_APT_REPO_URL:-} in
"" ) ;;
https://* ) ;;
* )
	echo "apt-repo: SPM_APT_REPO_URL must be https" >&2
	exit 1
	;;
esac

gnupg=$(mktemp -d)
trap 'rm -rf "$gnupg"' EXIT
chmod 700 "$gnupg"
export GNUPGHOME=$gnupg

if [ -n "${SPM_APT_SIGNING_PASSPHRASE:-}" ]; then
	printf '%s' "$SPM_APT_SIGNING_PASSPHRASE" > "$gnupg/pass"
	chmod 600 "$gnupg/pass"
fi

gpg_cmd() {
	if [ -n "${SPM_APT_SIGNING_PASSPHRASE:-}" ]; then
		gpg --batch --yes --pinentry-mode loopback --passphrase-file "$gnupg/pass" "$@"
	else
		gpg --batch --yes "$@"
	fi
}

if [ -n "${SPM_APT_SIGNING_KEY_FILE:-}" ]; then
	gpg_cmd --import "$SPM_APT_SIGNING_KEY_FILE"
else
	printf '%s\n' "$SPM_APT_SIGNING_KEY" | gpg_cmd --import
fi

rm -rf "$out"
mkdir -p "$out/pool/main" "$out/dists/master"

arches=""
for deb in $debs; do
	base=$(basename "$deb")
	case $base in
	*_amd64.deb) arch=amd64 ;;
	*_arm64.deb) arch=arm64 ;;
	*)
		echo "apt-repo: unsupported package name $base" >&2
		exit 1
		;;
	esac
	mkdir -p "$out/pool/main/$arch"
	cp "$deb" "$out/pool/main/$arch/$base"
	case " $arches " in
	*" $arch "*) ;;
	*) arches="$arches $arch" ;;
	esac
done
arches=$(printf '%s\n' $arches | sort | tr '\n' ' ' | sed 's/ $//')

for arch in $arches; do
	mkdir -p "$out/dists/master/main/binary-$arch"
	(
		cd "$out"
		apt-ftparchive packages "pool/main/$arch" > "dists/master/main/binary-$arch/Packages"
		gzip -n -c "dists/master/main/binary-$arch/Packages" > "dists/master/main/binary-$arch/Packages.gz"
	)
done

conf=$(mktemp)
cat > "$conf" <<EOF
APT::FTPArchive::Release::Origin "spm";
APT::FTPArchive::Release::Label "spm";
APT::FTPArchive::Release::Suite "master";
APT::FTPArchive::Release::Codename "master";
APT::FTPArchive::Release::Architectures "$arches";
APT::FTPArchive::Release::Components "main";
APT::FTPArchive::Release::Description "spm-agent";
EOF
(
	cd "$out"
	apt-ftparchive -c "$conf" release dists/master > dists/master/Release
)
rm -f "$conf"

(
	cd "$out/dists/master"
	gpg_cmd --armor --detach-sign --output Release.gpg Release
	gpg_cmd --clearsign --output InRelease Release
)
gpg_cmd --export > "$out/spm-archive.gpg"

if grep -R -q "BEGIN PGP PRIVATE KEY BLOCK" "$out"; then
	echo "apt-repo: private key leaked into output" >&2
	exit 1
fi
