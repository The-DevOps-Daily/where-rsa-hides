#!/usr/bin/env bash
# Build the same TLS server with the same Go toolchain twice, changing only
# the go line in go.mod, and scan both. Needs Go 1.24+ and a built scanner.
set -euo pipefail
cd "$(dirname "$0")"
SCANNER=${SCANNER:-../../where-rsa-hides}
go version
for line in 1.23 1.24; do
  dir=$(mktemp -d)
  cp server.go "$dir/"
  printf 'module demo\n\ngo %s\n' "$line" > "$dir/go.mod"
  (cd "$dir" && go build -o server .)
  port=$((18000 + ${line#1.}))
  "$dir/server" 127.0.0.1:$port & pid=$!
  sleep 1
  echo "== go.mod says go $line"
  "$SCANNER" tls 127.0.0.1:$port | grep -E 'tls-kex|CHECK'
  kill $pid; rm -rf "$dir"
done
