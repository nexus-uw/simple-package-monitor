#!/bin/sh
# Print the version to stamp into a release build.
# A vX.Y.Z tag is that version without the v.
# Any other checkout, including master, is 0.1.0~git<count>.<shortsha>
# so apt treats a later commit as a newer package. Needs full git history.
set -eu
if [ "${GITHUB_REF_TYPE:-}" = "tag" ]; then
	tag=${GITHUB_REF_NAME:?}
	ver=${tag#v}
	printf '%s\n' "$ver" | grep -Eq '^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$'
	printf '%s\n' "$ver"
	exit 0
fi
count=$(git rev-list --count HEAD)
short=$(git rev-parse --short=12 HEAD)
printf '0.1.0~git%s.%s\n' "$count" "$short"
