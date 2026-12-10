#!/usr/bin/env bash
# Run spm-agent --dump as a non-root user inside Debian and Ubuntu images
# and check that stdout is schema v1 JSON.
#
# Usage: scripts/container-dump.sh path/to/spm-agent [image ...]
# CONTAINER_RUNTIME selects docker (default) or podman.

set -euo pipefail

agent=$(realpath "${1:?path to spm-agent}")
shift
if [[ $# -eq 0 ]]; then
  set -- debian:12 debian:13 ubuntu:22.04 ubuntu:24.04
fi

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
    if ! command -v "$runtime" >/dev/null 2>&1; then
      echo "container runtime ${runtime} not found" >&2
      exit 1
    fi
    cmd=("$runtime")
    ;;
esac

tmpdir=$(mktemp -d)
trap 'rm -rf "$tmpdir"' EXIT

for image in "$@"; do
  safe=${image//[:\/]/_}
  out="$tmpdir/${safe}.json"
  echo "== ${image} =="
  "${cmd[@]}" run --rm "${extra[@]}" -v "${agent}:/spm-agent:ro" "$image" /bin/sh -c '
    if ! id spm >/dev/null 2>&1; then
      if command -v useradd >/dev/null 2>&1; then
        useradd --system --create-home --shell /bin/sh spm
      else
        adduser --system --disabled-password --gecos "" --shell /bin/sh spm
      fi
    fi
    su -s /bin/sh spm -c "/spm-agent --dump"
  ' >"$out"

  python3 - "$out" "$image" <<'PY'
import json, sys
path, image = sys.argv[1], sys.argv[2]
with open(path) as f:
    report = json.load(f)
assert report["schema_version"] == 1, report.get("schema_version")
assert report["agent_version"], "empty agent_version"
assert report["reported_at"], "empty reported_at"
assert report["host"]["hostname"], "empty hostname"
osid = report["host"]["os"]["id"]
expect = "debian" if image.startswith("debian") else "ubuntu"
assert osid == expect, (image, report["host"]["os"])
assert isinstance(report["errors"], list)
assert isinstance(report["reboot_required"]["required"], bool)
assert isinstance(report["reboot_required"]["packages"], list)
assert isinstance(report["apt"]["packages"], list)
assert report["apt"]["pending_count"] == len(report["apt"]["packages"])
sec = sum(1 for p in report["apt"]["packages"] if p["security"])
assert report["apt"]["security_count"] == sec, (sec, report["apt"]["security_count"])
for p in report["apt"]["packages"]:
    assert p["name"] and p["candidate"], p
    if p["security"]:
        assert p["origin"], p
print(
    "ok {image}: {pretty}, pending={pending}, security={sec}, errors={errors}".format(
        image=image,
        pretty=report["host"]["os"]["pretty_name"],
        pending=report["apt"]["pending_count"],
        sec=report["apt"]["security_count"],
        errors=len(report["errors"]),
    )
)
PY
done
