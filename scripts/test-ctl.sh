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
for field in "$hub" n-1 'Hong Kong 1' '2026-12-27T00:00:00Z'; do
    grep -Fq "$field" "$proc/output"
done
if grep -Eq 'node_token|PRIVATE|HIDDEN' "$proc/output"; then exit 1; fi
for invalid in '{"node_token":"PRIVATE"' '{"node_name":{"node_token":"PRIVATE"}}'; do
    printf '%s\n' "$invalid" > "$agent"
    reject_fleet status
    if grep -Eq 'node_token|PRIVATE' "$proc/output"; then exit 1; fi
done
echo "mogate-ctl tests passed"
