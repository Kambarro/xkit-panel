#!/bin/bash
# build-panel.sh — сборка бинарников панели с метаданными канала/коммита.
#
# НЕ установка — только локальная сборка. Никаких signing keys/публикаций.
# Parent добавит Version var + BuildChannel/BuildCommit/BuildDirty в main.go
# и CLI --build-info JSON. Этот скрипт передаёт значения через -ldflags.
#
# Usage: ./scripts/build-panel.sh <version> [channel]
#   version: X.Y.Z (main) or X.Y.Z-dev.N (dev)
#   channel: main (default) or dev
#
# Artefacts:
#   xkit-panel-linux-64        (amd64)
#   xkit-panel-linux-arm64-v8a (aarch64)
#   xkit-panel-build-info.json (metadata: version, channel, commit, dirty)

set -euo pipefail

VERSION="${1:-}"
CHANNEL="${2:-main}"

# --- Validate inputs (regex BEFORE shell, no injection) ---
validate_version() {
    local v="$1" ch="$2"
    if [ "$ch" = "dev" ]; then
        echo "$v" | grep -qE '^[0-9]+\.[0-9]+\.[0-9]+-dev\.[0-9]+$'
    else
        echo "$v" | grep -qE '^[0-9]+\.[0-9]+\.[0-9]+$'
    fi
}

if [ -z "$VERSION" ]; then
    echo "Usage: $0 <version> [channel=main|dev]"
    echo "  version: X.Y.Z (main) or X.Y.Z-dev.N (dev)"
    echo "  channel: main (default) or dev"
    exit 1
fi

if [ "$CHANNEL" != "main" ] && [ "$CHANNEL" != "dev" ]; then
    echo "ERROR: channel must be 'main' or 'dev', got: $CHANNEL"
    exit 1
fi

if ! validate_version "$VERSION" "$CHANNEL"; then
    echo "ERROR: version '$VERSION' does not match channel '$CHANNEL' format"
    echo "  main: X.Y.Z       (e.g. 8.0.0)"
    echo "  dev:  X.Y.Z-dev.N (e.g. 8.0.0-dev.1)"
    exit 1
fi

# Keep the offline guide within budget and reject dangling contextual links.
GOOS="$(go env GOHOSTOS)" GOARCH="$(go env GOHOSTARCH)" go test -run '^TestEmbeddedGuide$' ./cmd/panel

# --- Git metadata ---
COMMIT="$(git rev-parse HEAD 2>/dev/null || echo 'unknown')"
DIRTY="false"
if ! git diff --quiet 2>/dev/null || ! git diff --cached --quiet 2>/dev/null; then
    DIRTY="true"
fi

# Dirty build для main канала — предупреждение (не блокируем, но метка видна)
if [ "$DIRTY" = "true" ] && [ "$CHANNEL" = "main" ]; then
    echo "WARN: working tree is dirty — binary will be marked as dirty build"
fi

echo "Building xkit-panel $VERSION (channel=$CHANNEL, commit=${COMMIT:0:8}, dirty=$DIRTY)"

LDFLAGS="-X main.Version=$VERSION -X main.BuildChannel=$CHANNEL -X main.BuildCommit=$COMMIT -X main.BuildDirty=$DIRTY"

# --- Build amd64 ---
source scripts/build-probe.sh
prepare_probe
echo "→ linux-64 (amd64)..."
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -tags xkit_probe -trimpath -buildvcs=false \
    -ldflags "$LDFLAGS" \
    -o "xkit-panel-linux-64" \
    ./cmd/panel

# --- Build arm64 ---
echo "→ linux-arm64-v8a (aarch64)..."
CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -tags xkit_probe -trimpath -buildvcs=false \
    -ldflags "$LDFLAGS" \
    -o "xkit-panel-linux-arm64-v8a" \
    ./cmd/panel

echo ""
echo "Done. Artefacts:"
ls -la xkit-panel-linux-64 xkit-panel-linux-arm64-v8a

# --- Export metadata JSON (matches CLI --build-info output) ---
cat > "xkit-panel-build-info.json" <<EOF
{
  "version": "$VERSION",
  "channel": "$CHANNEL",
  "commit": "$COMMIT",
  "dirty": $DIRTY
}
EOF
echo "Metadata: xkit-panel-build-info.json"
echo ""
echo "Verify: ./xkit-panel-linux-64 --build-info"
