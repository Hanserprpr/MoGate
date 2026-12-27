#!/usr/bin/env bash
# Compare requests served by an actual Nginx and by MoGate's imported site.
# Only generated files are mounted. Both host ports are ephemeral loopback ports.
set -euo pipefail
cd "$(dirname "$0")/.."
root=$(mktemp -d "${TMPDIR:-/tmp}/mogate-nginx.XXXXXXXX")
root=$(cd "$root" && pwd -P)
container=""
cleanup() {
  if [[ -n "$container" ]]; then docker stop --time 3 "$container" >/dev/null || true; fi
  rm -f "$root/default.conf" "$root/backend.conf" "$root/public/index.html" "$root/public/asset.txt" \
    "$root/public/start.html" "$root/public/error.html" "$root/files/doc.txt" \
    "$root/public/guide/start.html" "$root/public/archive/year/start.html"
  rmdir "$root/public/guide" "$root/public/archive/year" "$root/public/archive" "$root/public" "$root/files" "$root"
}
trap cleanup EXIT
mkdir -p "$root/public/guide" "$root/public/archive/year" "$root/files"
printf nested >"$root/public/guide/start.html"
printf archive >"$root/public/archive/year/start.html"
printf home >"$root/public/start.html"
printf fallback >"$root/public/index.html"
printf resource >"$root/public/asset.txt"
printf document >"$root/files/doc.txt"
printf denied >"$root/public/error.html"
cat >"$root/backend.conf" <<'CONF'
server {
    listen 8090;
    location / { return 200 "$request_method|$request_uri|$http_x_tier|$http_x_origin_verify"; }
}
CONF
sed "s!__ROOT__!$root!g" >"$root/default.conf" <<'CONF'
map $http_x_tenant $tier { default free; paid pro; }
server {
    listen 8080;
    server_name app.local;
    root __ROOT__/public;
    index start.html index.html;
    set $safe_path "/";
    if ($request_uri ~ "^(?<raw_path>/[^?]*)") { set $safe_path $raw_path; }
    set $key "$uri|$arg_id";
    if ($key ~ "^/transfer/[a-z]+[|][1-9][0-9]*$") { set $safe_path "$safe_path?id=$arg_id"; }
    if ($uri ~ "^/transfer/(?!keep/)") { return 301 "https://next.example$safe_path"; }
    rewrite ^/legacy/(.*)$ /api/$1 last;
    location = /offline {
        error_page 502 504 =503 @unavailable;
        return 502;
    }
    location @unavailable {
        default_type application/json;
        charset utf-8;
        charset_types application/json;
        add_header Retry-After 5 always;
        add_header Cache-Control "private, no-store" always;
        return 503 '{"error":"unavailable"}';
    }
    error_page 403 /error.html;
    location / { try_files $uri $uri/ /start.html; }
    location /archive/ { try_files $uri $uri/ =404; }
    location = /private { return 403; }
    location /files/ { alias __ROOT__/files/; }
    location /moved/ { return 307 https://new.example$request_uri; }
    location ~* ^/old/(.*)$ { return 308 https://new.example/$1; }
    location = /submit { return 308 /submit/; }
    location /submit/ {
        proxy_set_header X-Origin-Verify "";
        proxy_pass http://127.0.0.1:8090/;
    }
    location ^~ /api/ {
        proxy_set_header X-Tier $tier;
        proxy_pass http://127.0.0.1:8090/v1/;
    }
}
CONF
chmod 755 "$root" "$root/public" "$root/files"
chmod 755 "$root/public/guide" "$root/public/archive" "$root/public/archive/year"
chmod 644 "$root"/*.conf "$root/public/"*.html "$root/public/asset.txt" "$root/files/"* \
  "$root/public/guide/start.html" "$root/public/archive/year/start.html"
container=$(docker run --rm --detach --publish 127.0.0.1::8080 --publish 127.0.0.1::8090 \
  --mount "type=bind,src=$root,dst=$root,readonly" \
  --mount "type=bind,src=$root/default.conf,dst=/etc/nginx/conf.d/default.conf,readonly" \
  --mount "type=bind,src=$root/backend.conf,dst=/etc/nginx/conf.d/backend.conf,readonly" \
  nginx:1.27-alpine)
MOGATE_TEST_NGINX_ADDRESS=$(docker port "$container" 8080/tcp)
MOGATE_TEST_ORIGIN_ADDRESS=$(docker port "$container" 8090/tcp)
export MOGATE_TEST_NGINX_ADDRESS MOGATE_TEST_ORIGIN_ADDRESS MOGATE_TEST_NGINX_CONF="$root/default.conf"
for attempt in {1..40}; do
  if docker exec "$container" wget -q -O /dev/null http://127.0.0.1:8080/; then break; fi
  sleep 0.25
done
go test ./internal/proxy -run '^TestNginxParity$' -count=1 -v || { docker logs "$container" >&2; exit 1; }
