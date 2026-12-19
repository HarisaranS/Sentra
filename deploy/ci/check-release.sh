#!/usr/bin/env bash
set -euo pipefail

cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.."
work_dir=$(mktemp -d)
trap 'rm -rf -- "$work_dir"' EXIT

go test ./...
go vet ./...
CGO_ENABLED=0 go build -trimpath -o "$work_dir/sentra" ./cmd/sentra
"$work_dir/sentra" --help > "$work_dir/help.txt"
grep -q '^Usage: sentra ' "$work_dir/help.txt"

mkdir "$work_dir/fixture"
cat > "$work_dir/fixture/package-lock.json" <<'JSON'
{"name":"release-fixture","lockfileVersion":3,"packages":{"":{"name":"release-fixture"},"node_modules/example":{"version":"1.2.3"}}}
JSON
"$work_dir/sentra" fs --format json "$work_dir/fixture" > "$work_dir/report.json"
grep -Eq '"name"[[:space:]]*:[[:space:]]*"example"' "$work_dir/report.json"
grep -Eq '"version"[[:space:]]*:[[:space:]]*"1.2.3"' "$work_dir/report.json"
