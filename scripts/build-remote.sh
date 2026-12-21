#!/usr/bin/env bash
# Build wpm.exe (command line) and wpm-gui.exe (desktop app) on the remote
# Docker host and pull them back.
#
# The local machine only holds the source: this script syncs it to the
# build host, runs vet + tests + the Windows builds inside a Go container,
# then copies dist/ (and the resolved go.mod/go.sum) back.
set -euo pipefail

cd "$(dirname "$0")/.."

# Machine-specific settings (the build host) can live in an untracked file
# instead of the environment.
if [ -f scripts/build.local.env ]; then
  set -a; . scripts/build.local.env; set +a
fi

HOST="${WPM_BUILD_HOST:?请设置 WPM_BUILD_HOST(构建主机的 SSH 名称),可写在 scripts/build.local.env 里}"
REMOTE_DIR="${WPM_BUILD_DIR:-/root/build/wpm}"
IMAGE="${WPM_GO_IMAGE:-golang:1.26-alpine}"

ssh "$HOST" "mkdir -p '$REMOTE_DIR'"
rsync -az --delete --exclude dist --exclude .git --exclude .claude ./ "$HOST:$REMOTE_DIR/"

# Named volumes keep the module and build caches between runs.
# The desktop app needs the Wails build tags, and a resource file carrying
# its manifest (run as administrator, per-monitor DPI).
ssh "$HOST" "docker run --rm \
  -v '$REMOTE_DIR':/src -w /src \
  -v wpm-gomod:/go/pkg/mod -v wpm-gobuild:/root/.cache/go-build \
  -e CGO_ENABLED=0 \
  '$IMAGE' sh -ec '
    go mod tidy
    GOOS=windows GOARCH=amd64 go vet -tags desktop,production ./...
    go test ./...
    mkdir -p dist
    stamp=\$(date -u +%Y%m%d-%H%M)
    GOOS=windows GOARCH=amd64 go build -trimpath \
      -ldflags \"-s -w -X main.build=\$stamp\" -o dist/wpm.exe ./cmd/wpm
    (cd cmd/wpm-gui && go run github.com/tc-hib/go-winres@v0.3.3 make --in winres/winres.json --arch amd64)
    GOOS=windows GOARCH=amd64 go build -trimpath -tags desktop,production \
      -ldflags \"-s -w -H windowsgui -X main.build=\$stamp\" -o dist/wpm-gui.exe ./cmd/wpm-gui
    ls -l dist/
  '"

mkdir -p dist
rsync -az "$HOST:$REMOTE_DIR/dist/" dist/
rsync -az "$HOST:$REMOTE_DIR/go.mod" "$HOST:$REMOTE_DIR/go.sum" ./
echo "已拉回: $(pwd)/dist/"
