#!/usr/bin/env bash
set +x # Never trace passwords, including the captured initialization output.
set -euo pipefail
umask 022

fail() { echo "安装失败：$*" >&2; exit 1; }
ask() {
    local answer
    read -r -p "$1 " answer <&3 && [[ "$answer" == [yY] || "$answer" == yes ]]
}

is_loopback_addr() {
    case "${1%:*}" in
        127.0.0.1|localhost|'[::1]') return 0 ;;
        *) return 1 ;;
    esac
}

download() {
    local url=$1 dest=$2 proto='=https'
    # Only the explicit loopback test endpoint may use plaintext. No HTTP redirects.
    if [[ $url != https://* ]]; then
        [[ -n ${MOGATE_RELEASE_BASE_URL:-} && $url =~ ^http://(127\.0\.0\.1|localhost)(:[0-9]+)?/ ]] ||
            fail "发布地址和镜像必须使用 HTTPS。"
        proto='=http'
    fi
    if command -v curl >/dev/null; then
        curl -q --globoff --proto "$proto" --proto-redir '=https' -fsSL --retry 2 "$url" -o "$dest"
    elif command -v wget >/dev/null; then
        # wget cannot reliably restrict the protocol of redirects.
        wget --max-redirect=0 -q -O "$dest" "$url" || {
            echo "wget 下载失败，如需跟随 HTTPS 重定向请安装 curl。" >&2
            return 1
        }
    else
        fail "请安装 curl 或 wget，或使用离线发布包。"
    fi
}

third_party_source() {
    [[ -n $1 ]] || return 1  # Local file.
    [[ -z ${MOGATE_MIRROR:-} ]] || return 0
    # Match the complete authority, never a host prefix such as github.com.example.org.
    [[ $1/ != https://github.com/* && ! $1/ =~ ^https?://(127\.0\.0\.1|localhost|\[::1\])(:[0-9]+)?/ ]]
}

unsigned_fallback() {
    if $require_signature; then fail "--verify-signature 要求有效签名。$1"; fi
    if ! $allow_unsigned; then fail "$1 如确认接受仅校验 SHA-256 的风险，请显式指定 --allow-unsigned。"; fi
    echo "安全警告：$1 已指定 --allow-unsigned，仅校验 SHA-256。" >&2
}

verify_signature() {
    local sums=$1 base=${2:-} sig=$1.sigstore.json identity_re=$cert_identity tag_re='.+'
    if ! command -v cosign >/dev/null; then
        if $require_signature; then fail "--verify-signature 需要安装 cosign。"; fi
        # An untrusted source can replace both the archive and its checksum list.
        if [[ -n $pinned_sha ]]; then
            echo "未安装 cosign，将核对指定的 SHA-256。" >&2
        elif third_party_source "$base"; then
            unsigned_fallback "第三方下载源需要通过 --sha256 指定可信校验值，或安装 cosign 验签。"
        else
            echo "安全提示：未安装 cosign，仅校验 SHA-256。建议用 --sha256 指定可信校验值，或安装 cosign 并启用 --verify-signature。" >&2
        fi
        return 0
    fi
    if [[ -n $base ]] && ! download "$base/SHA256SUMS.sigstore.json" "$sig"; then
        unsigned_fallback "无法下载签名包 SHA256SUMS.sigstore.json。"
        return 0
    fi
    if [[ ! -s $sig ]]; then
        unsigned_fallback "签名包 SHA256SUMS.sigstore.json 缺失或为空。"
        return 0
    fi
    if [[ -z $identity_re ]]; then
        if [[ -z $repo ]]; then
            unsigned_fallback "无法确定发布签名身份，请用 --repo OWNER/REPO 指定 GitHub 仓库。"
            return 0
        fi
        validate_repo
        # Quote literal dots in GitHub repository names and anchor the full SAN.
        if [[ $version != latest ]]; then
            [[ $version =~ ^[a-zA-Z0-9][a-zA-Z0-9_.+-]*$ ]] || fail "版本号无效。"
            tag_re=${version//./[.]}
            tag_re=${tag_re//+/[+]}
        fi
        identity_re="^https://github[.]com/${repo//./[.]}/[.]github/workflows/release[.]yml@refs/tags/${tag_re}$"
    fi
    if cosign verify-blob --bundle "$sig" --certificate-identity-regexp "$identity_re" \
        --certificate-oidc-issuer "$issuer" "$sums"; then
        echo "SHA256SUMS 签名验证通过。"
    else
        unsigned_fallback "SHA256SUMS 签名验证失败。"
    fi
}

verify() {
    local file=$1 sums=$2 name=$3 expected actual
    [[ -s $sums ]] || fail "缺少 SHA256SUMS，无法校验 $name。"
    verify_signature "$sums" "${4:-}"
    expected=$(awk -v name="$name" 'NF==2 && ($2==name || $2=="*"name) {print tolower($1)}' "$sums")
    [[ $expected =~ ^[a-f0-9]{64}$ ]] || fail "SHA256SUMS 中缺少唯一有效的 $name 校验值。"
    [[ -z $pinned_sha || $expected == "$pinned_sha" ]] || fail "$name 的 SHA256SUMS 与指定的 SHA-256 不匹配。"
    if command -v sha256sum >/dev/null; then
        actual=$(sha256sum < "$file")
    elif command -v shasum >/dev/null; then
        actual=$(shasum -a 256 < "$file")
    else
        fail "请安装 sha256sum 或 shasum。"
    fi
    [[ ${actual%% *} == "$expected" ]] || fail "$name SHA-256 校验失败，未解压。"
    echo "$name SHA-256 校验通过。"
}

validate_repo() {
    [[ $repo =~ ^[a-zA-Z0-9-]+/[a-zA-Z0-9_.-]+$ && ${repo#*/} != . && ${repo#*/} != .. ]] ||
        fail "请用 --repo OWNER/REPO 或 MOGATE_REPO 指定 GitHub 仓库。"
}

github_release() {
    local origin=${MOGATE_INSTALL_URL:-} path
    if [[ -z $repo ]]; then
        if [[ -z $origin && -n $root && -d $root/.git ]] && command -v git >/dev/null; then
            origin=$(git -C "$root" config --get remote.origin.url || true)
        fi
        case "$origin" in
            https://raw.githubusercontent.com/*/*/*)
                path=${origin#https://raw.githubusercontent.com/}
                repo=${path%%/*}; path=${path#*/}; repo="$repo/${path%%/*}" ;;
            https://github.com/*|git@github.com:*)
                repo=${origin#https://github.com/}; repo=${repo#git@github.com:}; repo=${repo%.git} ;;
        esac
        repo=${repo:-Hanserprpr/MoGate}
    fi
    validate_repo
    [[ $version =~ ^[a-zA-Z0-9][a-zA-Z0-9_.+-]*$ ]] || fail "版本号无效。"
    path="download/$version"
    if [[ $version == latest ]]; then path=latest/download; fi
    release_url="https://github.com/$repo/releases/$path"
    if [[ -n ${MOGATE_MIRROR:-} ]]; then release_url="${MOGATE_MIRROR%/}/$release_url"; fi
}

prepare_release() {
    local name="mogate-linux-$arch.tar.gz" archive="" candidate base asset here
    root=""; binary=""
    # A piped, privileged installer must never pick up files from the caller's cwd.
    if [[ -n $script ]]; then
        here=$(cd "$(dirname "$script")" && pwd)
        root=$here
        if [[ -f $here/mogate.service ]]; then root=$(dirname "$here"); fi
        if [[ -z $release_url ]]; then
            for candidate in "$here/mogate" "$root/mogate"; do
                if [[ -s $candidate ]]; then binary=$candidate; break; fi
            done
            if [[ -z $binary ]]; then
                for candidate in "$here/$name" "$root/$name" "$root/dist/$name"; do
                    if [[ -s $candidate ]]; then archive=$candidate; break; fi
                done
            fi
            if [[ -z $binary && -z $archive && -s $root/bin/mogate-linux-$arch ]]; then
                binary=$root/bin/mogate-linux-$arch
            fi
        fi
    fi
    tmp=$(mktemp -d)
    trap 'rm -rf -- "$tmp"' EXIT
    if [[ -n $archive || -n $binary ]]; then
        asset=${archive:-$binary}
        if [[ -n $pinned_sha || $require_signature == true || -n $archive ]]; then
            verify "$asset" "${asset%/*}/SHA256SUMS" "${asset##*/}"
        fi
    else
        if [[ -z $release_url ]]; then github_release; fi
        if [[ -z $repo && $release_url =~ ^https://github\.com/([^/]+/[^/]+)/releases/ ]]; then
            repo=${BASH_REMATCH[1]}
        fi
        base=${release_url%/}
        case "${base%%\?*}" in
            *.tar.gz|*.tgz|*/mogate|*/mogate-linux-"$arch")
                asset=$base; base=${asset%/*}; name=${asset##*/}; name=${name%%\?*} ;;
            *) asset="$base/$name" ;;
        esac
        echo "正在下载 Linux/$arch 发布文件…"
        download "$asset" "$tmp/download"
        download "$base/SHA256SUMS" "$tmp/SHA256SUMS"
        verify "$tmp/download" "$tmp/SHA256SUMS" "$name" "$base"
        case "$name" in
            *.tar.gz|*.tgz) archive=$tmp/download ;;
            *) binary=$tmp/download ;;
        esac
    fi
    if [[ -n $archive ]]; then
        root=$tmp/package
        mkdir "$root"
        tar -xzf "$archive" -C "$root"
        binary=$root/mogate
    fi
    src=$root/deploy
    cli=$root/mogate-ctl
    if [[ ! -f $cli ]]; then cli=$src/mogate-ctl; fi
    templates=("$src"/mogate.service "$src"/docker-compose.{crowdsec,openappsec}.yml
        "$src"/crowdsec/mogate-{acquis,parser,profile,scenario}.yaml
        "$src"/openappsec/nginx/default.conf "$src"/openappsec/policy/local_policy.yaml)
    for candidate in "$binary" "$cli" "${templates[@]}"; do
        [[ -n $root && -s $candidate && -f $candidate && ! -L $candidate ]] || fail "请使用完整发布包，缺少有效文件：$candidate"
    done
}

script=${BASH_SOURCE[0]:-}
main() {
    initial_password=${MOGATE_ADMIN_PASSWORD:-}
    admin=""
    admin_tls=false
    release_url=${MOGATE_RELEASE_BASE_URL:-${MOGATE_RELEASE_URL:-}}
    repo=${MOGATE_REPO:-${GITHUB_REPOSITORY:-}}
    version=${MOGATE_VERSION:-latest}
    pinned_sha=${MOGATE_SHA256:-}
    require_signature=${MOGATE_VERIFY_SIGNATURE:-false}
    allow_unsigned=${MOGATE_ALLOW_UNSIGNED:-false}
    cert_identity=""
    issuer=https://token.actions.githubusercontent.com
    interactive=true
    no_demo_site=false
    verify_only=false
    original_args=("$@")
    while (( $# )); do
        case "$1" in
            -h|--help)
                echo "用法：sudo bash install.sh [--admin-addr 127.0.0.1:9443] [--admin-tls] [--non-interactive] [--no-demo-site]"
                echo "  --no-demo-site     首次安装时不创建演示站点，不占用演示端口 8080。已有站点不受影响。"
                echo "      [--repo OWNER/REPO] [--version latest|v1.0.0] [--release-url HTTPS地址] [--verify-only]"
                echo "      [--sha256 <64-hex>] [--verify-signature] [--allow-unsigned] [--cert-identity-regexp 正则] [--cert-oidc-issuer URL]"
                echo "  --sha256           指定从可信渠道取得的发布文件 SHA-256。第三方源未安装 cosign 时必填。"
                echo "  --verify-signature 强制使用 cosign 验证 SHA256SUMS.sigstore.json，优先于 --allow-unsigned。"
                echo "  --allow-unsigned   显式接受验签不可用或失败的风险，仍校验 SHA-256。"
                echo "已安装 cosign 时默认必须验签成功。直接从 GitHub 下载且未安装 cosign 时仅校验 SHA-256。"
                echo "远程监听自动启用 HTTPS。默认验签身份为指定仓库的 release.yml 标签工作流。"
                echo "环境变量：MOGATE_REPO、MOGATE_VERSION、MOGATE_MIRROR（HTTPS）、MOGATE_RELEASE_URL、"
                echo "          MOGATE_SHA256、MOGATE_VERIFY_SIGNATURE=true、MOGATE_ALLOW_UNSIGNED=true。"
                return 0 ;;
            --verify-only) verify_only=true ;;
            --verify-signature) require_signature=true ;;
            --allow-unsigned) allow_unsigned=true ;;
            --sha256) pinned_sha=${2:?--sha256 需要校验值}; shift ;;
            --sha256=) fail "--sha256 需要校验值。" ;;
            --sha256=*) pinned_sha=${1#*=} ;;
            --cert-identity-regexp) cert_identity=${2:?--cert-identity-regexp 需要正则}; shift ;;
            --cert-identity-regexp=*) cert_identity=${1#*=} ;;
            --cert-oidc-issuer) issuer=${2:?--cert-oidc-issuer 需要 URL}; shift ;;
            --cert-oidc-issuer=*) issuer=${1#*=} ;;
            --non-interactive) interactive=false ;;
            --no-demo-site) no_demo_site=true ;;
            --admin-tls) admin_tls=true ;;
            --repo) repo=${2:?--repo 需要 OWNER/REPO}; shift ;;
            --repo=*) repo=${1#*=} ;;
            --version) version=${2:?--version 需要版本号}; shift ;;
            --version=*) version=${1#*=} ;;
            --admin-addr) admin=${2:?--admin-addr 需要地址}; shift ;;
            --admin-addr=*) admin=${1#*=} ;;
            --release-url) release_url=${2:?--release-url 需要地址}; shift ;;
            --release-url=*) release_url=${1#*=} ;;
            *) fail "未知参数：$1，请查看 --help。" ;;
        esac
        shift
    done
    [[ -z ${MOGATE_MIRROR:-} || $MOGATE_MIRROR =~ ^https://[^/[:space:]]+(/[^[:space:]]*)?$ ]] ||
        fail "MOGATE_MIRROR 必须使用 HTTPS。"
    [[ $require_signature == true || $require_signature == false ]] || fail "MOGATE_VERIFY_SIGNATURE 必须是 true 或 false。"
    [[ $allow_unsigned == true || $allow_unsigned == false ]] || fail "MOGATE_ALLOW_UNSIGNED 必须是 true 或 false。"
    [[ -n $issuer ]] || fail "--cert-oidc-issuer 不可为空。"
    if [[ -n $pinned_sha ]]; then
        [[ $pinned_sha =~ ^[a-fA-F0-9]{64}$ ]] || fail "--sha256 需要 64 位十六进制校验值。"
        pinned_sha=$(printf '%s' "$pinned_sha" | tr 'A-F' 'a-f')
    fi
    if ! $verify_only && (( EUID != 0 )); then
        command -v sudo >/dev/null && [[ -f $script ]] || fail "请使用 root 或 sudo bash -s -- ...。"
        exec sudo --preserve-env=MOGATE_ADMIN_PASSWORD,MOGATE_RELEASE_URL,MOGATE_RELEASE_BASE_URL,MOGATE_REPO,MOGATE_VERSION,MOGATE_MIRROR,MOGATE_INSTALL_URL,MOGATE_SHA256,MOGATE_VERIFY_SIGNATURE,MOGATE_ALLOW_UNSIGNED -- bash "$script" "${original_args[@]}"
    fi
    unset MOGATE_ADMIN_PASSWORD
    case $(uname -m) in
        x86_64|amd64) arch=amd64 ;;
        aarch64|arm64) arch=arm64 ;;
        *) fail "仅支持 amd64 或 arm64。" ;;
    esac
    if $verify_only; then
        prepare_release
        echo "Linux/$arch 发布文件检查通过，未安装。"
        return 0
    fi
    [[ $(uname -s) == Linux ]] || fail "仅支持 Linux。"
    setup_input
    install_service
}

setup_input() {
    if $interactive; then
        if [[ -t 0 ]]; then
            exec 3<&0
        elif [[ -r /dev/tty ]] && { exec 3</dev/tty; } 2>/dev/null; then
            :
        else
            interactive=false
        fi
    fi
}

detect_unit_admin_addr() {
    local addr=""
    if [[ $init == systemd && -f $unit_file ]]; then
        addr=$(awk '
            /^[[:space:]]*ExecStart[[:space:]]*=/ {
                addr = ""
                for (i = 2; i <= NF; i++) {
                    if ($i ~ /^--?admin-addr$/) addr = $(++i)
                    else if ($i ~ /^--?admin-addr=/) {
                        addr = $i
                        sub(/^[^=]*=/, "", addr)
                    }
                }
            }
            END {print addr}
        ' "$unit_file")
    fi
    if [[ -z $addr && -s $prefix/admin-addr ]]; then addr=$(cat "$prefix/admin-addr"); fi
    printf '%s\n' "${addr:-127.0.0.1:9443}"
}

configure_admin() {
    local unit_file=$1 env_file=$2 default_admin
    existing_admin=$(detect_unit_admin_addr)
    default_admin=$existing_admin
    if $interactive && [[ -z $admin ]]; then
        read -r -p "控制台监听地址 [默认 $default_admin，建议仅对可信网络开放]：" admin <&3
    fi
    admin=${admin:-$default_admin}
    if [[ $admin =~ ^[0-9]+$ ]]; then admin=:$admin; fi
    [[ $admin =~ ^([[:alnum:].-]+|\[[[:xdigit:]:.]+\])?:([1-9][0-9]{0,4})$ ]] || fail "地址应为 :端口、主机:端口 或 [IPv6]:端口。"
    port=${admin##*:}
    (( port <= 65535 )) || fail "端口超出范围。"

    tls_flag=""
    if [[ $init == systemd && -f $unit_file ]] && grep -Eq '^ExecStart=.*[[:space:]]--?admin-tls-(cert|key)(=|[[:space:]])' "$unit_file"; then
        fail "当前服务使用自定义证书参数，请先将证书路径迁移至 /etc/mogate/environment，避免升级时丢失配置。"
    fi
    # The last assignment wins, including an empty value.
    if [[ -f $env_file ]] && awk '
        /^[[:space:]]*MOGATE_ADMIN_TLS_CERT=/ {
            sub(/^[^=]*=/, "")
            gsub(/[[:space:]"\047]/, "")
            cert = $0
        }
        END {exit (cert == "")}
    ' "$env_file"; then
        if $admin_tls; then fail "已配置自定义证书，请先移除自签 HTTPS 参数。"; fi
        return 0
    fi
    # Preserve self-signed TLS on upgrades unless a custom certificate replaced it.
    if [[ -f $unit_file ]] && grep -Eq '(^|[[:space:]])--?admin-tls-self-signed(=(1|[Tt]|true|True|TRUE))?([[:space:]]|$)' "$unit_file"; then
        admin_tls=true
    fi
    if ! is_loopback_addr "$admin"; then
        tls_flag=" -admin-tls-self-signed"
        echo "远程监听地址 $admin 已自动启用自签 HTTPS；如需自有证书请配置 /etc/mogate/environment。"
    elif $admin_tls || { $interactive && ask "是否为管理控制台开启自签 HTTPS？[y/N，默认 N 直接回车跳过]"; }; then
        tls_flag=" -admin-tls-self-signed"
    fi
}

render_systemd_unit() {
    sed -E "s/ -admin-addr [^[:space:]]+ / -admin-addr $admin$tls_flag /" "$1"
}

check_admin_port() {
    local existing_port=${existing_admin##*:}
    if listening "$port"; then
        # A healthy installation can change its bind address on the same port.
        if [[ -z $existing_admin || $existing_port != "$port" ]] ||
           ! "$ctl" status >/dev/null 2>&1; then
            fail "控制台端口 $port 已占用，请指定其他 --admin-addr。"
        fi
    fi
}

check_install_ports() {
    check_admin_port
    if $new && ! $no_demo_site && { [[ $port == 8080 ]] || listening 8080; }; then
        fail "演示站点需要 8080 端口。保留现有服务时，请加 --no-demo-site 跳过演示站点。"
    fi
}

# Initialize as the daemon user, so the database and WAL stay writable.
init_database() {
    local args=("$prefix/bin/mogate" -data-dir "$data" -init-only -admin-addr "$admin" "$@")
    if $no_demo_site; then args+=(-no-demo-site); fi
    if [[ -n $tls_flag ]]; then args+=(-admin-tls-self-signed); fi
    if command -v runuser >/dev/null; then
        runuser -u mogate -- "${args[@]}"
    else
        su -s /bin/sh -c 'exec "$@"' mogate sh "${args[@]}"
    fi
}

install_service() {
    if command -v systemctl >/dev/null && [[ -d /run/systemd/system ]]; then
        init=systemd
    elif command -v rc-service >/dev/null && command -v rc-update >/dev/null; then
        init=openrc
    else
        fail "需要正在运行的 systemd 或 OpenRC。"
    fi

    prefix=/opt/mogate
    data=/var/lib/mogate
    ctl=/usr/local/bin/mogate-ctl
    new=true
    if [[ -s $data/mogate.db || -s $data/aegis.db ]]; then new=false; fi
    mem=$(awk '/^MemTotal:/ {print int($2/1024)}' /proc/meminfo)
    echo "Linux/$arch · 内存 ${mem} MiB · 推荐 2C4G，主服务内存上限 512 MiB（systemd）。"
    if (( mem < 3500 )); then echo "内存有限，建议先单独运行主服务，按需启用可选引擎。"; fi

    unit_file=/etc/systemd/system/mogate.service
    if [[ $init == openrc ]]; then unit_file=/etc/init.d/mogate; fi
    configure_admin "$unit_file" /etc/mogate/environment
    listening() {
        local files=(/proc/net/tcp)
        if [[ -r /proc/net/tcp6 ]]; then files+=(/proc/net/tcp6); fi
        awk -v port="$(printf '%04X' "$1")" '$4=="0A" && $2 ~ ":" port "$" {found=1} END {exit !found}' "${files[@]}"
    }
    check_install_ports

    prepare_release

    if ! id -u mogate >/dev/null 2>&1; then
        nologin=$(command -v nologin || echo /bin/false)
        if command -v useradd >/dev/null; then
            useradd --system --user-group --no-create-home --home-dir "$data" --shell "$nologin" mogate
        else
            addgroup -S mogate
            adduser -S -D -H -h "$data" -G mogate -s "$nologin" mogate
        fi
    fi
    [[ $(id -u mogate) != 0 ]] || fail "mogate 不可为 root。"
    mkdir -p "$prefix/bin" "$prefix/deploy" "$data" "$(dirname "$ctl")"
    chown mogate:mogate "$data"
    chmod 700 "$data"
    install -m 0755 "$binary" "$prefix/bin/mogate.new"
    if command -v setcap >/dev/null; then
        setcap 'cap_net_bind_service=+ep' "$prefix/bin/mogate.new" || echo "警告：无法设置低端口权限，请检查文件系统。"
    elif [[ $init == openrc ]]; then
        echo "若需监听 80/443，请安装 libcap 并对 mogate 授予 cap_net_bind_service。"
    fi
    mv -f "$prefix/bin/mogate.new" "$prefix/bin/mogate"
    install -m 0755 "$cli" "$ctl"
    for file in "${templates[@]}"; do
        dest=$prefix/deploy/${file#"$src/"}
        mkdir -p "$(dirname "$dest")"
        # Preserve the operator's origin and policies during upgrades.
        if [[ $file == "$src/openappsec/"* && -f $dest ]]; then continue; fi
        install -m 0644 "$file" "$dest"
    done
    valid_password() {
        local LC_ALL=C
        (( ${#initial_password} >= 8 && ${#initial_password} <= 72 )) &&
            [[ $initial_password != *$'\n'* && $initial_password != *$'\r'* ]]
    }
    prompt_password() {
        local confirmation
        while true; do
            IFS= read -rs -p '请设置管理员初始密码（8-72位，直接回车自动生成 16 位随机强密码）：' initial_password <&3 || fail "读取密码失败。"
            echo
            if [[ -z $initial_password ]]; then return; fi
            if ! valid_password; then
                echo '密码长度应为 8–72 字节，请重新输入。'
                continue
            fi
            IFS= read -rs -p '请再次输入管理员初始密码：' confirmation <&3 || fail "读取密码失败。"
            echo
            if [[ $initial_password == "$confirmation" ]]; then return; fi
            echo '两次输入的密码不一致，请重新输入。'
        done
    }

    generated_password=""
    if $new; then
        if $interactive && [[ -z $initial_password ]]; then prompt_password; fi
        if [[ -n $initial_password ]]; then
            valid_password || fail "初始密码必须为单行，长度为 8–72 字节。"
            printf '%s\n' "$initial_password" | init_database -init-password-stdin
        else
            generated_password=$(init_database)
            [[ ${#generated_password} == 16 ]] || fail "未获取到新密码，请检查数据库或使用 sudo mogate-ctl reset-password。"
        fi
    fi
    unset initial_password
    printf '%s\n' "$admin" > "$prefix/admin-addr"
    if [[ $init == systemd ]]; then
        render_systemd_unit "$src/mogate.service" > "$unit_file"
        systemctl daemon-reload
        systemctl enable mogate
        systemctl restart mogate
    else
        # Alpine Linux uses OpenRC by default.
        sed "s/ -data-dir /$tls_flag -data-dir /" > /etc/init.d/mogate <<'OPENRC'
#!/sbin/openrc-run
command=/opt/mogate/bin/mogate
command_args="-admin-addr $(cat /opt/mogate/admin-addr) -data-dir /var/lib/mogate"
command_user=mogate:mogate
directory=/var/lib/mogate
command_background=true
pidfile=/run/mogate.pid
output_log=/var/log/mogate.log
error_log=/var/log/mogate.log
export GOMAXPROCS=2 GOMEMLIMIT=384MiB
# Read only the two certificate paths. Never source environment files as shell code.
if [ -r /etc/mogate/environment ]; then
    tls_path() {
        awk -v key="$1" '
            $0 ~ "^[[:space:]]*" key "=" {
                sub(/^[^=]*=[[:space:]]*/, "")
                sub(/[[:space:]]*$/, "")
                gsub(/^["\047]|["\047]$/, "")
                value = $0
            }
            END {print value}
        ' /etc/mogate/environment
    }
    MOGATE_ADMIN_TLS_CERT=$(tls_path MOGATE_ADMIN_TLS_CERT)
    MOGATE_ADMIN_TLS_KEY=$(tls_path MOGATE_ADMIN_TLS_KEY)
    export MOGATE_ADMIN_TLS_CERT MOGATE_ADMIN_TLS_KEY
fi
depend() { need net; }
OPENRC
        chmod 0755 /etc/init.d/mogate
        rc-update add mogate default
        rc-service mogate restart
    fi

    for ((i=0; i<30; i++)); do
        if listening "$port" && status_output=$("$ctl" status 2>&1); then break; fi
        sleep 1
    done
    (( i < 30 )) || fail "主服务未能启动，请运行 mogate-ctl logs 查看原因。若未收到初始密码，请执行 sudo mogate-ctl reset-password。"
    if $interactive; then
        if ask "是否现在一键开启 CrowdSec 威胁情报联动？[y/N，默认 N 直接回车跳过]"; then
            "$ctl" crowdsec enable <&3 || echo "CrowdSec 未完成配置，请稍后重试。"
        fi
        if ask "是否现在一键开启 open-appsec ML 引擎（需约 1GB 空闲内存）？[y/N，默认 N 直接回车跳过]"; then
            "$ctl" openappsec enable <&3 || echo "open-appsec 未完成配置，请稍后重试。"
        fi
    fi
    echo "┌── 墨关 MoGate 已启动 ──────────────────────────"
    printf '%s\n' "$status_output"
    if [[ -n $generated_password ]]; then
        printf '│ 初始登录  admin / %s（仅显示一次，首次登录将强制要求修改）\n' "$generated_password"
        unset generated_password
    elif $new; then
        echo "│ 初始登录  admin / 您设置的密码"
    else
        echo "│ 已保留原有账号和数据"
    fi
    echo "│ 请限制控制台来源 IP。使用自签证书时请核对证书指纹。"
    echo "│ 管理菜单  sudo mogate-ctl"
    echo "└────────────────────────────────────────────"
}

if [[ -z $script || $script == "$0" ]]; then main "$@"; fi
