#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."
bash -n deploy/mogate-ctl
source deploy/mogate-ctl
proc=$(mktemp -d)
trap 'rm -rf -- "$proc"' EXIT

# Emulate the Linux process files without requiring a daemon or root.
curl() { printf '%s\n' "$*" > "$proc/request"; }
check_status() {
    admin_status "$proc" > "$proc/output"
    grep -Fq "控制台  $1" "$proc/output"
    grep -Fq "$1/api/v1/health" "$proc/request"
    if [[ $1 == https:* ]]; then
        grep -Fq -- ' -k ' "$proc/request"
    elif grep -Fq -- ' -k ' "$proc/request"; then
        exit 1
    fi
}
: > "$proc/environ"
printf '%s\0' mogate -admin-addr 127.0.0.1:9000 > "$proc/cmdline"
check_status http://127.0.0.1:9000
printf '%s\0' MOGATE_ADMIN_TLS_SELF_SIGNED=true > "$proc/environ"
check_status https://127.0.0.1:9000
printf '%s\0' -admin-tls-self-signed=false >> "$proc/cmdline"
check_status http://127.0.0.1:9000
printf '%s\0' MOGATE_ADMIN_TLS_CERT=/cert MOGATE_ADMIN_TLS_KEY=/key > "$proc/environ"
check_status https://127.0.0.1:9000
: > "$proc/environ"
printf '%s\0' mogate '--admin-addr=[::1]:9999' -admin-tls-self-signed > "$proc/cmdline"
check_status 'https://[::1]:9999'
printf '%s\0' mogate -admin-addr 127.0.0.1:9900 -admin-tls-cert /cert -admin-tls-key /key > "$proc/cmdline"
check_status https://127.0.0.1:9900

as_service() { printf '%s\n' "$*" >> "$proc/commands"; }
disable_2fa <<<n
if (disable_2fa someone <<<y); then exit 1; fi
[[ ! -e $proc/commands ]]
disable_2fa <<<y
disable_2fa admin <<<yes
[[ $(grep -Fxc "$waf -data-dir $data -disable-2fa" "$proc/commands") == 2 ]]

# Capture the exact argv and stdin at the service boundary, without sudo or a daemon.
data=$proc
hub=https://hub.example.com:9443
pin=$(printf 'ab%.0s' {1..32})
join_token='one-time=secret%42'
as_service() {
    printf '%s\0' "$@" > "$proc/argv"
    cat > "$proc/stdin"
    echo configure >> "$proc/actions"
    return "${configure_result:-0}"
}
service_action() { echo "$*" >> "$proc/actions"; }
check_fleet_change() {
    printf '%s\0' "$waf" -data-dir "$data" "$@" | cmp - "$proc/argv"
    printf 'configure\nrestart\n' | cmp - "$proc/actions"
    : > "$proc/actions"
}
check_join() {
    fleet_cmd join "$@" </dev/null > "$proc/output" 2>&1
    check_fleet_change -fleet-join -fleet-hub "$hub" -fleet-token-stdin \
        -fleet-pin "$pin" -fleet-name 'Hong Kong 1' -fleet-group hk
    printf '%s\n' "$join_token" | cmp - "$proc/stdin"
    grep -Fq '已接入远端主控' "$proc/output"
    if grep -Fq "$join_token" "$proc/output"; then exit 1; fi
}
check_join --hub "$hub" --token "$join_token" --pin "$pin" --name 'Hong Kong 1' --group hk
check_join --hub="$hub" --token="$join_token" --pin="$pin" --name='Hong Kong 1' --group=hk
fleet_cmd leave </dev/null > "$proc/output"
check_fleet_change -fleet-leave
grep -Fq '恢复单机模式' "$proc/output"

reject_fleet() {
    if (fleet_cmd "$@") </dev/null > "$proc/output" 2>&1; then exit 1; fi
    if grep -Fq "$join_token" "$proc/output"; then exit 1; fi
}
reject_fleet join --token "$join_token"
reject_fleet join --hub "$hub"
reject_fleet join --hub "$hub" --token
reject_fleet join --hub "$hub" --token "$join_token" --unknown=x
reject_fleet leave --token "$join_token"
reject_fleet status --hub "$hub"
[[ ! -s $proc/actions ]]
configure_result=1
reject_fleet join --hub "$hub" --token "$join_token"
reject_fleet leave
printf 'configure\nconfigure\n' | cmp - "$proc/actions"
unset configure_result

fleet_cmd status > "$proc/output"
grep -Fxq '当前为单机/主控模式（未接入远端主控）' "$proc/output"
agent=$data/fleet-agent.json
printf '%s\n' '{"hub_url":"https://hub.example.com:9443","node_token":"PRIVATE","node_id":"n-1","node_name":"Hong Kong 1","joined_at":"2026-12-27T00:00:00Z","extra":"HIDDEN"}' > "$agent"
fleet_cmd status > "$proc/output" 2>&1
# Managed nodes use the Hub without requiring a local Docker installation.
(
    check_docker() { echo unexpected > "$proc/docker"; exit 1; }
    sidecar crowdsec status | grep -Fq '主控'
    for action in enable disable; do
        if (sidecar crowdsec "$action") > "$proc/error" 2>&1; then exit 1; fi
        grep -Fq '请在主控操作' "$proc/error"
    done
    [[ ! -e $proc/docker ]]
)
for field in "$hub" n-1 'Hong Kong 1' '2026-12-27T00:00:00Z'; do
    grep -Fq "$field" "$proc/output"
done
if grep -Eq 'node_token|PRIVATE|HIDDEN' "$proc/output"; then exit 1; fi
for invalid in '{"node_token":"PRIVATE"' '{"node_name":{"node_token":"PRIVATE"}}'; do
    printf '%s\n' "$invalid" > "$agent"
    reject_fleet status
    if grep -Eq 'node_token|PRIVATE' "$proc/output"; then exit 1; fi
done
# Retry a starting service, but never sleep after a successful first probe.
(
    calls=0 waits=0
    curl() { (( ++calls >= ready )); }
    sleep() { [[ $1 == 1 ]]; (( ++waits )); }
    ready=1
    admin_status "$proc" >/dev/null
    [[ $calls == 1 && $waits == 0 ]]
    calls=0 ready=3
    admin_status "$proc" >/dev/null
    [[ $calls == 3 && $waits == 2 ]]
    calls=0 ready=4
    if (admin_status "$proc") >/dev/null 2>&1; then exit 1; fi
)

# Exercise the real CLI guard without invoking sudo or touching a live unit.
if (( EUID != 0 )); then
    if bash deploy/mogate-ctl upgrade </dev/null > "$proc/output" 2>&1; then exit 1; fi
    grep -Fq '请使用 sudo mogate-ctl upgrade' "$proc/output"
fi
(
    unset MOGATE_REPO MOGATE_MIRROR MOGATE_INSTALL_URL
    export TEST_DIR=$proc TMPDIR=$proc
    init=systemd prefix=$proc unit_file=$proc/unit env_file=$proc/environment
    systemctl() { echo MainPID=0; }
    curl() {
        printf '%s\n' "${@: -3:1}" > "$proc/url"
        printf '%s\n' "${@: -1}" > "$proc/script"
        cat > "${@: -1}" <<'INSTALLER'
printf '%s\0' "$@" > "$TEST_DIR/install-argv"
printf '%s\n' "${MOGATE_MIRROR:-}" > "$TEST_DIR/mirror"
exit "${INSTALL_RESULT:-0}"
INSTALLER
        return "${download_result:-0}"
    }
    echo 127.0.0.1:9443 > "$prefix/admin-addr"
    echo 'ExecStart=/opt/mogate/bin/mogate -admin-addr 0.0.0.0:9443 -admin-tls-self-signed -data-dir /var/lib/mogate' > "$unit_file"
    upgrade <<<n >/dev/null
    for invalid in --version --repo=../bad --mirror=http://example.org --sha256=bad --unknown; do
        if upgrade --yes "$invalid" >/dev/null 2>&1; then exit 1; fi
    done
    [[ ! -e $proc/url ]]
    upgrade --yes
    grep -Fxq https://raw.githubusercontent.com/Hanserprpr/MoGate/main/deploy/install.sh "$proc/url"
    printf '%s\0' --non-interactive --admin-addr 0.0.0.0:9443 --repo Hanserprpr/MoGate --version latest --admin-tls |
        cmp - "$proc/install-argv"
    [[ ! -e $(cat "$proc/script") ]]

    echo 'ExecStart=mogate --admin-addr=[::1]:8443 --admin-tls-self-signed=true' > "$unit_file"
    echo 'MOGATE_ADMIN_TLS_CERT=/custom.pem' > "$env_file"
    MOGATE_INSTALL_URL=http://127.0.0.1:8080/install.sh
    upgrade --version=v1.2.3 --repo owner/repo --mirror https://mirror.example.org --sha256 "$pin" --verify-signature <<<y
    grep -Fxq "$MOGATE_INSTALL_URL" "$proc/url"
    grep -Fxq https://mirror.example.org "$proc/mirror"
    printf '%s\0' --non-interactive --admin-addr '[::1]:8443' --repo owner/repo --version v1.2.3 --sha256 "$pin" --verify-signature |
        cmp - "$proc/install-argv"
    : > "$unit_file"
    MOGATE_REPO=test/repo
    upgrade --yes --allow-unsigned
    printf '%s\0' --non-interactive --admin-addr 127.0.0.1:9443 --repo test/repo --version latest --allow-unsigned |
        cmp - "$proc/install-argv"
    export INSTALL_RESULT=17
    result=0
    upgrade --yes || result=$?
    [[ $result == 17 && ! -e $(cat "$proc/script") ]]
    : > "$proc/install-argv"
    download_result=1
    if upgrade --yes >/dev/null 2>&1; then exit 1; fi
    [[ ! -s $proc/install-argv && ! -e $(cat "$proc/script") ]]
)
# Exercise import-nginx without root, a real service or ownership changes.
(
    data=$proc/import-data
    mkdir "$data"
    waf=mock_mogate
    path="$proc/nginx conf/*.conf"
    mock_mogate() {
        printf 'root %s\n' "$*" >> "$proc/import"
        if [[ $* == *-nginx-dry-run* ]]; then
            printf '%s\n' "${preview_line:-[可导入] example.test 端口 80}"
            printf '%s\n' '预览模式（--dry-run），未写入任何站点。'
            return 0
        fi
        printf '%s\n' "${save_line:-$preview_line}" '保存结果'
        return "${save_result:-0}"
    }
    chown() { printf 'chown %s\n' "$*" >> "$proc/import"; }
    service_action() { echo "$*" >> "$proc/import"; }
    chown_line="chown -h mogate:mogate $data/mogate.db $data/mogate.db-wal $data/mogate.db-shm $data/mogate.db-journal"
    import_nginx --dry-run --path "$path" </dev/null >/dev/null
    printf 'root -data-dir %s -import-nginx -nginx-path=%s -nginx-dry-run\n%s\n' "$data" "$path" "$chown_line" | cmp - "$proc/import"
    : > "$proc/import"
    preview_line=$'[可导入] example.test :443 [TLS/本地证书]\n  [已转换] test.conf:1 server · listen'
    import_nginx --certs --verbose <<<y > "$proc/output"
    [[ $(grep -c -- '-nginx-certs -nginx-verbose' "$proc/import") == 2 ]]
    [[ $(grep -c '已转换' "$proc/output") == 1 ]]
    grep -q '保存结果' "$proc/output"
    save_line='[跳过-冲突] example.test :443'
    import_nginx --verbose --yes > "$proc/output"
    grep -q '跳过-冲突' "$proc/output"
    unset save_line
    : > "$proc/import"
    preview_line="[跳过-不支持] 端口 80"
    import_nginx </dev/null >/dev/null
    printf 'root -data-dir %s -import-nginx -nginx-dry-run\n%s\n' "$data" "$chown_line" | cmp - "$proc/import"
    : > "$proc/import"
    preview_line="[禁用草稿] review.test 端口 80"
    import_nginx --drafts <<<y >/dev/null
    grep -Fxq "root -data-dir $data -import-nginx -nginx-drafts" "$proc/import"
    : > "$proc/import"
    import_nginx --drafts <<<n >/dev/null
    if grep -q reload "$proc/import"; then exit 1; fi
    preview_line="[可导入] example.test 端口 80"
    : > "$proc/import"
    import_nginx <<<n >/dev/null
    printf 'root -data-dir %s -import-nginx -nginx-dry-run\n%s\n' "$data" "$chown_line" | cmp - "$proc/import"
    : > "$proc/import"
    import_nginx --yes --mode protect --enable </dev/null >/dev/null
    args="-data-dir $data -import-nginx -nginx-mode=protect -nginx-enable"
    printf 'root %s -nginx-dry-run\n%s\nroot %s\n%s\nreload-or-restart\n' "$args" "$chown_line" "$args" "$chown_line" | cmp - "$proc/import"
    : > "$proc/import"
    save_result=17
    result=0
    import_nginx --certs <<<y >/dev/null || result=$?
    [[ $result == 17 && $(grep -c '^chown ' "$proc/import") == 2 ]]
    grep -Fxq "root -data-dir $data -import-nginx -nginx-certs" "$proc/import"
    if grep -q reload "$proc/import"; then exit 1; fi
    if (import_nginx --path) >/dev/null 2>&1; then exit 1; fi

    # A managed confirmation must keep its Hub and never touch the replica.
    : > "$data/fleet-agent.json"
    : > "$proc/import"
    if (import_nginx --yes) >/dev/null 2>&1; then exit 1; fi
    [[ $(wc -l < "$proc/import") -eq 1 ]]
    preview_line=$'[受管节点] node-edge https://hub.example.test\n[可导入] example.test :443 [TLS/本地证书]'
    mock_mogate() {
        if [[ $* == *-nginx-dry-run* ]]; then
            printf '%s\n' "$preview_line" '预览模式（--dry-run），未写入任何站点。'
        else
            printf '%s\n' "${MOGATE_IMPORT_EXPECT_NODE:-missing}" >> "$proc/import"
            printf '%s\n' "$preview_line" '主控已保存 1 个禁用站点'
            return "$save_result"
        fi
    }
    : > "$proc/import"
    import_nginx --certs <<<n >/dev/null
    import_nginx --certs --dry-run >/dev/null
    [[ ! -s $proc/import ]]
    save_result=0
    import_nginx --certs <<<y > "$proc/output"
    printf '%s\n' 'node-edge https://hub.example.test' | cmp - "$proc/import"
    [[ $(grep -c '受管节点' "$proc/output") == 1 ]]
    grep -q '主控已保存' "$proc/output"
    save_result=19
    result=0
    import_nginx --certs --yes >/dev/null || result=$?
    [[ $result == 19 && $(wc -l < "$proc/import") -eq 2 ]]
)
echo "mogate-ctl tests passed"
