#!/usr/bin/env bash
# Source from the build/test scripts. Never download an executable at probe time.
clean_probe() {
  rm -f -- "$probe_dir"/{amd64,arm64}{,.gz}
  rmdir -- "$probe_dir"
}
prepare_probe() {
  probe_dir="$PWD/internal/nodesapi/.probe-build"
  mkdir -m 700 "$probe_dir" || { printf 'Another probe build is active or staging directory exists\n' >&2; return 1; }
  trap clean_probe EXIT
  local arch
  for arch in amd64 arm64; do
    CGO_ENABLED=0 GOOS=linux GOARCH="$arch" go build -trimpath -buildvcs=false -ldflags='-s -w' -o "$probe_dir/$arch" ./cmd/awgprobe
    gzip -n -c "$probe_dir/$arch" > "$probe_dir/$arch.gz"
  done
}
