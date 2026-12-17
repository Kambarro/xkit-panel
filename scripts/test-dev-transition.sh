#!/usr/bin/env bash
# Offline release gate. Supply previously downloaded official linux-64 assets.
set -euo pipefail
cd "$(dirname "$0")/.."
root=$(realpath "${1:?directory containing v1.9.3/ and v2.0.2-dev.3/}")
[[ $(go env GOHOSTARCH) == amd64 && $(go env GOHOSTOS) == linux ]]
for tag in v1.9.3 v2.0.2-dev.3; do
  dir="$root/$tag"
  ssh-keygen -Y verify -f assets/allowed_signers -I xkit-release -n xkit-release -s "$dir/SHA256SUMS.sig" < "$dir/SHA256SUMS"
  (cd "$dir" && awk '$2=="xkit-panel-linux-64"{print}' SHA256SUMS | sha256sum -c -)
  "$dir/xkit-panel-linux-64" --build-info | python3 -c 'import json,sys; b=json.load(sys.stdin); assert "v"+b["version"]==sys.argv[1] and not b["dirty"]' "$tag"
done
# Never label these local test builds as release binaries.
for item in candidate:5 next:6 broken:7; do
  CGO_ENABLED=0 go build -trimpath -buildvcs=false -ldflags "-s -w -X main.Version=2.0.2-dev.${item#*:} -X main.BuildChannel=dev -X main.BuildCommit=$(git rev-parse HEAD) -X main.BuildDirty=false" -o "$root/${item%:*}/xkit-panel-linux-64" ./cmd/panel
done
# Hide any local Xray executable. The test refuses to run with real service files.
export XKIT_TRANSITION_FIXTURES="$root"
unshare -Urm --propagation private sh -ec 'mount -t tmpfs tmpfs /usr/local/bin; go test -count=1 -v ./internal/panelupdate -run "^TestDevTransitionFrom193$"'
