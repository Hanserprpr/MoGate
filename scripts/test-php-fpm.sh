#!/usr/bin/env bash
# Optional local integration test. Only a generated document root is mounted.
set -euo pipefail
cd "$(dirname "$0")/.."
root=$(mktemp -d "${TMPDIR:-/tmp}/mogate-fpm.XXXXXXXX")
root=$(cd "$root" && pwd -P)
container=""
cleanup() {
  if [[ -n "$container" ]]; then docker stop "$container" >/dev/null || true; fi
  rm -f "$root/index.php" "$root/asset.txt"
  rmdir "$root"
}
trap cleanup EXIT
cat >"$root/index.php" <<'PHP'
<?php
header("X-App-Test: php-fpm");
http_response_code(201);
echo $_SERVER["REQUEST_METHOD"]."|".$_SERVER["REQUEST_URI"]."|".$_SERVER["SCRIPT_NAME"]."|".$_GET["q"]."|".file_get_contents("php://input");
PHP
printf static >"$root/asset.txt"
chmod 755 "$root"
chmod 644 "$root/index.php" "$root/asset.txt"
container=$(docker run --rm --detach --publish 127.0.0.1::9000 --mount "type=bind,src=$root,dst=$root,readonly" php:8.3-fpm-alpine)
export MOGATE_TEST_FPM_ROOT="$root"
MOGATE_TEST_FPM_ADDRESS=$(docker port "$container" 9000/tcp)
export MOGATE_TEST_FPM_ADDRESS
for attempt in {1..40}; do
  if docker exec "$container" php -r 'exit(@fsockopen("127.0.0.1",9000) ? 0 : 1);'; then break; fi
  sleep 0.25
done
go test ./internal/proxy -run '^TestPHPFPMIntegration$' -count=1 -v
