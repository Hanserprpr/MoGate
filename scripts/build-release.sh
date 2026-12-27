#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")/.."
case "${1:-}" in
    --skip-web) shift ;;
    '') (cd web && npm ci --no-audit --no-fund && npm run build) ;;
    *) echo "Usage: $0 [--skip-web]" >&2; exit 2 ;;
esac
if (( $# )); then echo "Usage: $0 [--skip-web]" >&2; exit 2; fi
[[ -s web/dist/index.html ]] || { echo "Missing web/dist, run without --skip-web" >&2; exit 1; }

export CGO_ENABLED=0 COPYFILE_DISABLE=1
go generate ./cmd/mogate
go test -tags embed_ui ./cmd/mogate

out=${MOGATE_DIST_DIR:-dist}
mkdir -p "$out"
work=$(mktemp -d "$out/.release.XXXXXXXX")
trap 'rm -rf "$work"' EXIT
stage=$work/package
mkdir -p "$stage/deploy/crowdsec" "$stage/deploy/openappsec/nginx" "$stage/deploy/openappsec/policy"
install -m 755 deploy/install.sh deploy/mogate-ctl "$stage/"
install -m 644 README.md LICENSE NOTICE "$stage/"
# Package only deployment templates. Do not distribute local env files,
# previous binaries, credentials, or downloaded model archives.
install -m 644 deploy/mogate.service deploy/docker-compose.{crowdsec,openappsec}.yml "$stage/deploy/"
install -m 644 deploy/crowdsec/mogate-{acquis,parser,profile,scenario}.yaml "$stage/deploy/crowdsec/"
install -m 644 deploy/openappsec/nginx/default.conf "$stage/deploy/openappsec/nginx/"
install -m 644 deploy/openappsec/policy/local_policy.yaml "$stage/deploy/openappsec/policy/"

for arch in amd64 arm64; do
    echo "Building linux/$arch"
    GOOS=linux GOARCH=$arch go build -trimpath -tags embed_ui -ldflags="-s -w" -o "$stage/mogate" ./cmd/mogate
    tar -czf "$work/mogate-linux-$arch.tar.gz" -C "$stage" mogate install.sh mogate-ctl deploy README.md LICENSE NOTICE
done
(
    cd "$work"
    if command -v sha256sum >/dev/null; then
        sha256sum mogate-linux-*.tar.gz > SHA256SUMS
    else
        shasum -a 256 mogate-linux-*.tar.gz > SHA256SUMS
    fi
    cat SHA256SUMS
)
mv "$work"/mogate-linux-*.tar.gz "$work/SHA256SUMS" "$out/"
