#!/usr/bin/env bash
# Regenerate the captured apt-get -s upgrade fixtures.
#
# Each image installs two local packages at 1.0, then sees 1.1 of one package
# from a repo whose Release fields match that distro's -updates archive and
# 1.1 of the other from its -security archive. The saved file is apt's stdout.
#
# Usage: scripts/capture-apt-fixtures.sh [debian:12 ...]
# CONTAINER_RUNTIME=podman (default) or docker.
set -euo pipefail

root=$(cd "$(dirname "$0")/.." && pwd)
inside="$root/scripts/capture-inside.sh"
out_dir="$root/internal/aptparse/testdata"
mkdir -p "$out_dir"

runtime=${CONTAINER_RUNTIME:-podman}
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
  docker)
    cmd=(docker)
    ;;
  *)
    echo "unsupported CONTAINER_RUNTIME=$runtime" >&2
    exit 1
    ;;
esac

if [[ $# -eq 0 ]]; then
  set -- debian:12 debian:13 ubuntu:22.04 ubuntu:24.04
fi

# env_for prints the -e flags for one image. Release fields were read from
# the public archives on 2026-12-10. DIST is the dists/ directory (the
# sources.list suite); SUITE is the Release Suite field apt prints.
env_for() {
  case "$1" in
    debian:12)
      cat <<'EOF'
-e BASE_DIST=bookworm -e BASE_SUITE=oldstable -e BASE_LABEL=Debian -e BASE_VERSION=12 -e BASE_CODENAME=bookworm -e BASE_ORIGIN=Debian
-e UPD_DIST=bookworm-updates -e UPD_SUITE=oldstable-updates -e UPD_LABEL=Debian -e UPD_VERSION=12-updates -e UPD_CODENAME=bookworm-updates -e UPD_ORIGIN=Debian
-e SEC_DIST=bookworm-security -e SEC_SUITE=oldstable-security -e SEC_LABEL=Debian-Security -e SEC_VERSION=12 -e SEC_CODENAME=bookworm-security -e SEC_ORIGIN=Debian
EOF
      ;;
    debian:13)
      cat <<'EOF'
-e BASE_DIST=trixie -e BASE_SUITE=stable -e BASE_LABEL=Debian -e BASE_VERSION=13 -e BASE_CODENAME=trixie -e BASE_ORIGIN=Debian
-e UPD_DIST=trixie-updates -e UPD_SUITE=stable-updates -e UPD_LABEL=Debian -e UPD_VERSION=13-updates -e UPD_CODENAME=trixie-updates -e UPD_ORIGIN=Debian
-e SEC_DIST=trixie-security -e SEC_SUITE=stable-security -e SEC_LABEL=Debian-Security -e SEC_VERSION=13 -e SEC_CODENAME=trixie-security -e SEC_ORIGIN=Debian
EOF
      ;;
    ubuntu:22.04)
      cat <<'EOF'
-e BASE_DIST=jammy -e BASE_SUITE=jammy -e BASE_LABEL=Ubuntu -e BASE_VERSION=22.04 -e BASE_CODENAME=jammy -e BASE_ORIGIN=Ubuntu
-e UPD_DIST=jammy-updates -e UPD_SUITE=jammy-updates -e UPD_LABEL=Ubuntu -e UPD_VERSION=22.04 -e UPD_CODENAME=jammy -e UPD_ORIGIN=Ubuntu
-e SEC_DIST=jammy-security -e SEC_SUITE=jammy-security -e SEC_LABEL=Ubuntu -e SEC_VERSION=22.04 -e SEC_CODENAME=jammy -e SEC_ORIGIN=Ubuntu
EOF
      ;;
    ubuntu:24.04)
      cat <<'EOF'
-e BASE_DIST=noble -e BASE_SUITE=noble -e BASE_LABEL=Ubuntu -e BASE_VERSION=24.04 -e BASE_CODENAME=noble -e BASE_ORIGIN=Ubuntu
-e UPD_DIST=noble-updates -e UPD_SUITE=noble-updates -e UPD_LABEL=Ubuntu -e UPD_VERSION=24.04 -e UPD_CODENAME=noble -e UPD_ORIGIN=Ubuntu
-e SEC_DIST=noble-security -e SEC_SUITE=noble-security -e SEC_LABEL=Ubuntu -e SEC_VERSION=24.04 -e SEC_CODENAME=noble -e SEC_ORIGIN=Ubuntu
EOF
      ;;
    *)
      echo "no Release profile for $1" >&2
      return 1
      ;;
  esac
}

capture() {
  local image=$1
  local stdout errfile dest apt_ver
  stdout=$(mktemp)
  errfile=$(mktemp)
  echo "== capturing $image ==" >&2
  # shellcheck disable=SC2046
  "${cmd[@]}" run --rm "${extra[@]}" \
    -v "$inside:/capture.sh:ro" \
    $(env_for "$image") \
    "$image" /bin/sh /capture.sh >"$stdout" 2>"$errfile" || {
      echo "capture failed for $image" >&2
      cat "$errfile" >&2
      exit 1
    }
  apt_ver=$(sed -n 's/^APT_VERSION=//p' "$errfile" | head -n 1)
  dest="$out_dir/$(echo "$image" | tr ':/' '--').txt"
  {
    echo "# captured from ${image}"
    echo "# command: apt-get -s -o Debug::NoLocking=true -o APT::Get::Show-User-Simulation-Note=false upgrade"
    echo "# apt: ${apt_ver:-unknown}"
    echo "# Release Label, Version, and Suite match this distro's real -updates and -security archives."
    echo "# The packages are local fixtures so the Inst lines stay stable; apt printed them."
    cat "$stdout"
  } >"$dest"
  echo "wrote $dest" >&2
  grep '^Inst ' "$dest" >&2 || true
  rm -f "$stdout" "$errfile"
}

for image in "$@"; do
  capture "$image"
done
