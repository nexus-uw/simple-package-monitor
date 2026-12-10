#!/bin/sh
# Print the semver stamped into the binaries and the .deb.
# An exact git tag vX.Y.Z (strict MAJOR.MINOR.PATCH) wins.
# Anything else, including a missing git checkout, is 0.0.0-dev+<sha>.
set -eu
root=$(CDPATH= cd -- "$(dirname "$0")/.." && pwd)
cd "$root"

ver=""
if tag=$(git describe --tags --exact-match HEAD 2>/dev/null); then
	case "$tag" in
	v*) ver=${tag#v} ;;
	esac
fi
if printf '%s\n' "$ver" | grep -Eq '^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$'; then
	printf '%s\n' "$ver"
	exit 0
fi

sha=$(git rev-parse --verify HEAD 2>/dev/null || printf '%s' unknown)
# Build metadata is alphanumerics and hyphens. A git SHA already is.
printf '0.0.0-dev+%s\n' "$sha"
