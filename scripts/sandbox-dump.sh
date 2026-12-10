#!/usr/bin/env bash
# Install the amd64 deb on a systemd host and run --dump inside the service
# sandbox. Confirms apt-get -s still works with ProtectSystem=strict and the
# rest of the unit's restrictions. Purges the package afterwards.
set -euo pipefail

deb=$(realpath "${1:?path to amd64 .deb}")
if [[ $(id -u) -eq 0 ]]; then
  sudo=()
else
  sudo=(sudo -n)
fi

"${sudo[@]}" env DEBIAN_FRONTEND=noninteractive apt-get install -y "$deb"
cleanup() {
  "${sudo[@]}" env DEBIAN_FRONTEND=noninteractive apt-get purge -y spm-agent >/dev/null 2>&1 || true
}
trap cleanup EXIT

unit=/usr/lib/systemd/system/spm-agent.service
props=()
in_service=0
while IFS= read -r line || [[ -n "$line" ]]; do
  case "$line" in
    "[Service]") in_service=1; continue ;;
    "["*) in_service=0; continue ;;
  esac
  [[ $in_service -eq 1 ]] || continue
  line="${line%%#*}"
  line="${line#"${line%%[![:space:]]*}"}"
  line="${line%"${line##*[![:space:]]}"}"
  [[ -n "$line" ]] || continue
  case "$line" in
    ExecStart=*|Type=*) continue ;;
  esac
  props+=(--property="$line")
done <"$unit"

out=$(mktemp)
err=$(mktemp)
trap 'rm -f "$out" "$err"; cleanup' EXIT
if ! "${sudo[@]}" systemd-run --wait --pipe --collect \
  "${props[@]}" \
  /usr/bin/spm-agent --dump >"$out" 2>"$err"; then
  echo "sandbox --dump failed" >&2
  cat "$err" >&2
  exit 1
fi

python3 - "$out" <<'PY'
import json, sys
text = open(sys.argv[1]).read()
start = text.find("{")
if start < 0:
    raise SystemExit("no JSON in sandbox output:\n" + text)
report = json.loads(text[start:])
assert report["schema_version"] == 1
errors = " ".join(report["errors"])
if "apt-get" in errors:
    raise SystemExit("apt simulation failed in the sandbox: " + errors)
print("ok sandbox: pending=%d held_back=%d errors=%d" % (
    report["apt"]["pending_count"],
    sum(1 for p in report["apt"]["packages"] if p["held_back"]),
    len(report["errors"]),
))
PY
