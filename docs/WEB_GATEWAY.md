# 墨关网关配置与 Nginx 迁移

本文适用于墨关 v1.3.0。基础网关功能从 v1.2.0 起提供。配置站点独立的请求体检查上限前，请将主控、控制台和所有受管节点升级至 v1.3.0 或更高版本。旧节点可能忽略新增字段。

## 选择入口

| 需求 | 管理端入口 | 关键设置 |
| --- | --- | --- |
| 前端构建目录、API、按路径分流 | 站点管理 → 网站 → 添加站点或编辑 → 基础与路由 | 路径分流、默认上游、负载均衡与健康检查 |
| 全站标头、重写、跨域、外部认证、代理超时、压缩与缓存 | 网站编辑器 → 网关策略 | 各条路径也能单独覆盖 |
| 访客证书验证、回源双向 TLS 和 HTTP 跳转 | 网站编辑器 → 证书与模式 | 证书、CA、端口和跳转状态码 |
| TCP、UDP 或按 SNI 分流 | 站点管理 → 四层转发 | 目标地址、允许来源、连接和速率限制 |
| 检查请求、清理缓存、查看会话 | 站点卡片 → 运行详情 | 本机和远程节点，清理缓存仅限本机 |
| 迁移已有配置 | 站点管理 → 从 Nginx 导入 | 粘贴、上传或扫描本机配置，逐项核对转换结果 |

下文的 JSON 示例可由管理员直接提交到 `POST /api/v1/sites`。示例默认禁用，不占用端口。启用前请替换示例域名、端口、上游地址和绝对目录，确认网关账号有读取目录、连接上游的权限。修改网站时 `PUT /api/v1/sites/:id` 中的 `web` 和 `routes` 分别整体替换，省略即保留。使用 `clear_web: true` 清除全站网关策略，使用 `routes: []` 清除路径规则。普通网站不需要设置 `web`。

## 静态首页、API 与公开内容缓存

本例中，`/legacy/orders?q=1` 内部重写为 `/api/orders?q=1`，上游最终收到 `/v1/orders?q=1`。`/public/` 仅供公开内容使用。`/orders/42` 返回前端首页，缺失的 `.js` 文件返回 404。

```json
{
  "name": "前端与 API",
  "domains": ["app.example.com"],
  "listen_port": 18080,
  "mode": "observe",
  "enabled": false,
  "lb_strategy": "least_conn",
  "health_check": {"enabled": true, "path": "/health", "interval_sec": 15, "timeout_sec": 3},
  "web": {
    "modules": ["request_id", "deny_trace"],
    "maps": [{
      "name": "tier",
      "source": "$http_x_plan",
      "cases": [{"match": "preview", "value": "preview"}],
      "default": "standard"
    }],
    "request_headers": [{"name": "X-Plan", "value": "$tier"}],
    "response_headers": [{"name": "X-Internal", "op": "remove"}],
    "rewrites": [{"pattern": "^/legacy/(.*)$", "replacement": "/api/$1"}],
    "proxy": {"connect_timeout_sec": 5, "read_timeout_sec": 30, "send_timeout_sec": 30, "retries": 1},
    "compression": {"gzip": true, "brotli": true, "level": 4, "min_bytes": 1024},
    "error_pages": [{"code": 503, "html": "<h1>{{status}} 暂时不可用</h1><p>请求编号 {{request_id}}</p>"}],
    "access_log": {"format": "$time_iso8601 $request_id $host $request $status $upstream_addr", "rotate_mb": 32, "keep_days": 7, "keep_files": 14}
  },
  "routes": [
    {"path": "/", "root": "/srv/app/dist", "index": "index.html", "spa": true},
    {"path": "/api", "exact": true, "redirect": {"code": 308, "location": "/api/"}},
    {"path": "/api/", "priority": true, "strip_prefix": true,
      "upstreams": [
        {"url": "http://127.0.0.1:9000/v1/", "weight": 2},
        {"url": "http://127.0.0.1:9001/v1/", "backup": true}
      ],
      "policy": {"request_headers": [{"name": "X-Origin-Verify", "op": "remove"}],
        "proxy": {"max_body_bytes": 8388608},
        "cors": {"origins": ["https://admin.example.com"], "headers": ["Authorization", "Content-Type"], "max_age": 600}}
    },
    {"path": "/public/", "upstreams": [{"url": "http://127.0.0.1:9100"}],
      "policy": {"cache": {"ttl": 120, "stale": 30, "max_mb": 32, "object_kb": 512, "key": "$tier"}}},
    {"path": "^/archive/(.*)$", "regex": true, "ignore_case": true,
      "redirect": {"code": 308, "location": "https://archive.example.com/$1"}},
    {"path": "/retired", "exact": true, "status": 410}
  ]
}
```

### 匹配顺序与继承

1. 按声明顺序计算站点 `maps`，执行第一条命中的全站 `rewrites`。WAF 检查对外请求，转发时使用改写后的路径。
2. 按解码后的路径匹配。精确规则优先，其次取最长字面前缀。该前缀设置 `priority: true` 时直接选中，否则按配置顺序尝试正则，未命中再用该前缀。`/api` 也会匹配 `/apix`，只需匹配子路径时使用 `/api/`。无匹配项时使用默认上游或返回 404。
3. 同一路径可以按 `when` 设置条件，数组内各项必须同时满足。相同字面路径先试带条件的规则。每项使用 `source`、`op` 和 `value`，比较操作支持 `eq`、`ne`、`prefix`、`regex`、`iregex`。例如 `{"source":"$request_method","op":"eq","value":"POST"}`。命名路径只允许内部跳转，不能设条件。
4. 每条路径只选一种目标。`root` 托管目录，`upstreams` 转发 HTTP，`app` 转发应用协议，`redirect` 返回跳转，`status` 返回指定的 400–599 状态码。`strip_prefix` 用上游路径替换字面匹配部分，`alias` 先去掉字面匹配部分再拼接文件路径。正则路径不支持这两项。区分大小写且以 `/` 结尾的非根代理或应用前缀可开 `auto_slash: true`。手动配置默认关闭，导入对应的 Nginx 前缀时自动开启。`auto_slash_code` 默认为 301，可选 308。精确路径优先，条件不匹配时不会跳转。
5. `routes[].policy` 覆盖全站 `web` 中的同类策略。标头先全站再路径，错误页优先路径，路径重写在选中后执行。`proxy` 逐字段继承，省略或留空时沿用上层。数值 0 也沿用上层，唯独 `retries: 0` 表示关闭重试。`cache`、`compression`、`cors` 和 `auth` 按整个对象替换。对单条路径关闭继承的缓存可用 `{"cache":{"ttl":0}}`，关闭动态压缩可用 `{"compression":{}}`。

### 变量与 URL

| 字段 | 含义 |
| --- | --- |
| `$host`、`$http_host`、`$scheme`、`$server_port` | 规范化主机名、原始 Host、访问协议和监听端口 |
| `$request_uri`、`$uri`、`$args`、`$query_string`、`$is_args` | 原始请求目标、当前解码路径、当前查询串、同义查询串、有参数时为 `?` |
| `$request_method`、`$remote_addr`、`$remote_port`、`$request_id`、`$proxy_host` | 请求方法、已解析客户端 IP、连接对端端口、请求 ID、选中上游的主机及端口。最后一项在选择上游后可用 |
| `$http_x_tenant`、`$arg_page` | 请求头 `X-Tenant` 和查询参数 `page`。传入值不会再次展开 |
| `$1`、`$2`、`$$` | 对应正则中的捕获组和字面美元符号 |

映射表可引用之前定义的变量。每个 `cases` 项可选择 `regex` 和 `ignore_case`，按顺序取第一项，未命中取 `default`。变量名使用小写字母开头，最长 48 个字符。每站最多 32 张表，每表最多 128 项。正则采用 Go RE2 语法，不支持 PCRE 回溯引用和环视断言。

导入时，`set` 和同级的多条 `if` 按顺序执行。条件可使用相等、不等、正则、反向正则与变量真假判断。正则捕获可用于命中分支内的赋值。固定域名后可接保存了原始路径的变量，展开后仍会检查域名和端口。条件跳转只发送模板里明确指定的查询参数。条件末尾的 `return 403` 和 `return 404` 可不带正文，命中后直接返回相应状态码。正则使用 RE2，仅能拆解前缀匹配位置唯一的部分尾部负向前瞻。嵌套条件和其他不支持的表达式会阻止自动导入。

重写 `code` 为 0 或省略时执行内部改写，目标必须是站内绝对路径。路径规则中的 `rematch: true` 重新匹配，内部查找最多循环 10 轮。301、302、307、308 表示浏览器跳转。重写目标未带查询串时沿用原参数，`drop_query: true` 可丢弃。路径目标 `redirect.location` 直接使用指定模板，需要保留完整路径和查询串时可写 `https://new.example$request_uri`。不要把访客提供的参数用作上游地址。

## 请求、回源与响应

### 精确跳转与自动补斜杠

- 示例中的精确路径对应 `location = /api { return 308 /api/; }`。墨关直接返回 `Location: /api/`，不访问上游，也不自动附加原查询串。若已有同名精确路径，请替换原规则。308 要求客户端跟随时保留请求方法和正文。
- 若需保留查询串，可省略精确规则，在 `/api/` 的代理路径上设置 `"auto_slash": true, "auto_slash_code": 308`。此时 `/api?q=1` 跳到 `/api/?q=1`。

### 标头、跨域与外部认证

- Nginx 的 `proxy_set_header X-Origin-Verify "";` 导入为上例的 `remove`。也可在站点或路径的「请求与回源」中添加回源请求头，选择「移除」，只填名称。防护规则先检查入站请求，回源时才清除同名请求头及尾部字段。操作顺序为站点规则、路径规则、认证服务的 `copy_headers`。若需始终清除，请勿在后续步骤重新添加同名字段。固定的 `X-Origin-Verify` 凭据不能写入标头规则。
- `request_headers` 和 `response_headers` 每项由 `name`、`op` 和 `value` 组成。`op` 默认为 `set`，也可用 `add` 或 `remove`。Host 仅支持在请求侧覆盖。网关负责连接、协议升级、正文长度、真实 IP 与转发链。常见凭据标头只接受删除或单个 `$http_` 引用。模板、应用参数、URL 和规则均会出现在站点详情或备份中，请勿填写固定密钥。`$http_cookie` 会移除网关认证、排队和粘性会话的内部 Cookie。
- `cors.origins` 接受带协议的完整来源。`credentials: true` 时逐项列举来源，不能使用 `*`。`methods` 默认 GET、HEAD、POST、OPTIONS。`headers` 允许预检请求的标头，`expose` 指定可读取的响应头，`max_age` 按秒设置，最长 86400。开启后墨关接管上游 CORS 响应头，在内容处理阶段应答符合条件的预检。
- `auth.url` 使用固定 HTTP(S) 地址。墨关以无请求体的 GET 发起子请求，传递应用 Cookie、Authorization、User-Agent、X-Original-URI、X-Original-Method 和访客信息。请只使用可信认证服务。不会跟随跳转，也不会使用回源客户端私钥。默认超时 5 秒，最长 60 秒。2xx 放行，401 和 403 原样返回状态，其他响应或连接错误返回 502。`copy_headers` 会先清空访客提交的同名标头，再复制认证响应值。

```json
{
  "name": "内部工作台",
  "domains": ["work.example.com"],
  "listen_port": 18081,
  "enabled": false,
  "mode": "observe",
  "upstream": "http://127.0.0.1:9300",
  "web": {
    "auth": {"url": "http://127.0.0.1:9400/check", "timeout_sec": 3, "copy_headers": ["X-User", "X-Team"]},
    "proxy": {"max_body_bytes": 10485760, "request_buffering": "on"},
    "access_log": {}
  },
  "routes": [
    {"path": "/events/", "upstreams": [{"url": "http://127.0.0.1:9301"}],
      "policy": {"proxy": {"buffering": "off", "read_timeout_sec": 90}}}
  ]
}
```

### 连接与传输

| 配置 | 行为 |
| --- | --- |
| `lb_strategy` | 全站共用算法，每条路径有自己的上游池。`round_robin` 为加权轮询，`ip_hash` 按 IP 选取，`least_conn` 按在途请求数与权重的比值选择，`sticky` 使用网关会话 Cookie |
| `upstreams[].backup` | 优先使用健康主节点，无可用主节点或重试耗尽主节点后选择备用节点。所有主动探测均失败时保留原有的全池尝试逻辑。启用 `health_check` 才会主动摘除故障节点 |
| `proxy.retries` | 额外尝试 0–5 个不同的上游节点。仅重试无请求体、无协议升级的 GET、HEAD、OPTIONS。触发条件为传输错误或 502、503、504 |
| `connect_timeout_sec`、`send_timeout_sec`、`read_timeout_sec` | 均在 `proxy` 中，单位为秒。分别控制建连、请求发送及等待上游响应。读取超时约束响应头及每次阻塞读取，响应已经开始时无法重新发送错误页 |
| `proxy.client_timeout_sec` | 从开始处理请求起计算的客户端读取期限。各项超时最多 86400 秒，未设置时沿用网关默认值 |
| `proxy.max_body_bytes` | 请求体字节上限，最高 1 TiB，超过时返回 413。站点的上传防护和 WAF 检查仍生效 |
| `proxy.request_buffering` | `on` 先收完再转发，超过 256 KiB 写临时文件，处理后清理。未设体积上限时缓冲最多 1 GiB。`off` 允许流式上传，未知长度且需检查上限或应用协议需要长度时仍会缓冲 |
| `proxy.buffering` | `on` 预读 `buffer_kb` 指定的 KiB 数，默认 64，最大 16384。SSE、gRPC、101 升级和声明 `X-Accel-Buffering: no` 的响应跳过预读。`off` 立即刷新并绕过代理缓存 |
| `proxy.limit_rate_kb`、`proxy.limit_after_kb` | 下载速度以 KiB/s 计，每个响应可先发送指定 KiB 的不限速数据。同一 HTTP/2 或 HTTP/3 连接上的流共享发送节奏 |

### 对齐请求体上限

代理、上传防护和 Coraza 各自检查请求大小。只修改代理上限不会放宽引擎限制。迁移 `client_max_body_size 64m` 并允许 64 MiB 的 JSON 时，按以下步骤配置。

1. 在「网关策略」将请求体上限设为 `67108864` 字节，并核对路径策略有无独立覆盖。
2. 在「核心安全」启用站点独立 OWASP CRS，核对偏执等级、异常评分阈值和检测分类，保留原防护强度。请求体总上限与非文件上限均填 `65536` KiB。仅需大文件上传时可单独提高总上限，保留较小的非文件上限。
3. 如已启用上传防护，核对其上限。对于 JSON 等普通正文，纯语义模式仍限制为 1 MiB。双引擎下，语义引擎检查普通正文的前 1 MiB，Coraza 检查整个获准请求体。

站点启用独立 CRS 且总上限高于 1024 KiB 时，纯语义和双引擎模式下的 `multipart/form-data` 上传都使用站点总上限和非文件上限。只有实际文件内容不计入非文件大小，分段头、边界和普通字段均计入。语义引擎检查文件名、类型、每个文件开头最多 4096 字节的可打印文本以及文件前后的表单字段。未启用该配置的纯语义站点仍使用 1 MiB 总上限。

Coraza 默认总上限为 1024 KiB，非文件上限为 128 KiB。提高上限会增加处理时长、内存和临时磁盘开销。超过 1 MiB 的请求在检查及回源期间共用每进程 64 MiB 的请求体预算，长度未知时按有效上限预留。预算不足时，拦截模式返回 503，观察模式继续执行后续检测。容量不足不计为攻击。解析、规则匹配和回源还需额外内存，部署前应按实际内容及并发量验证资源配额。

### HTTPS 和双向认证

网站证书沿用 `tls_enabled`、`cert_pem`、`key_pem` 和 `auto_tls`。同一网站开启 HTTPS 与 `force_https` 后，可用 `web.redirect_port` 增加一个明文跳转监听。目标为网站主监听端口。`web.redirect_code` 可选 301、302、307、308，默认 301。需要保留原请求方法时优先考虑 307 或 308。

- `web.http2` 可独立开启 HTTP/2 支持，包括原生 gRPC 明文回源。`ws_grpc_inspect` 另行控制消息检查。
- `web.client_ca_pem` 填写签发访客证书的 CA。启用后访客必须提供有效客户端证书。使用 HTTP/2、HTTP/3 和复用连接时也按当前站点的 CA 校验。
- `web.origin_tls` 用于 HTTPS 上游。`ca_pem` 指定上游信任根，留空使用系统信任。`server_name` 指定 SNI 和验证名。`cert_pem` 与 `key_pem` 配置客户端证书和私钥，应用于此站点的 HTTPS 目标。将使用不同信任关系的上游分到不同网站。
- 回源私钥保存后不再回显。脱敏备份仅在原站点仍有相应私钥、证书及信任设置未变、部署节点未变、没有新增 HTTPS 上游地址时才能自动恢复。迁移至新机器时应另行准备证书、私钥和认证密码。

### 错误页、压缩和缓存

`error_pages` 的每项用 `code` 匹配一个 400–599 状态码。内联 `html` 或绝对目录 `root` 配合以 `/` 开头的 `file` 支持不超过 128 KiB 的 HTML，保留原错误状态。可用占位符 `{{status}}`、`{{message}}`、`{{uri}}` 和 `{{request_id}}`。WAF 拦截、验证和维护页仍由相应防护功能生成。

也可以用 `named` 指向返回固定错误响应的命名路径。以下禁用站点示例对应 `error_page 502 504 =503 @unavailable`。回源连接失败或超时时返回 503，应用主动返回的 502、504 原样传递。

```json
{
  "name": "服务不可用响应",
  "domains": ["service.example.com"],
  "listen_port": 18083,
  "listen_addresses": ["127.0.0.1", "::1"],
  "mode": "observe",
  "enabled": false,
  "upstream": "http://127.0.0.1:9000",
  "web": {
    "real_ip": {"header": "X-Forwarded-For", "trusted_proxies": ["192.0.2.10/32"], "recursive": true},
    "intercept_errors": "off",
    "error_pages": [
      {"code": 502, "named": "@unavailable", "status": 503},
      {"code": 504, "named": "@unavailable", "status": 503}
    ]
  },
  "routes": [{
    "path": "@unavailable",
    "status": 503,
    "status_content_type": "application/json; charset=utf-8",
    "status_body": "{\"message\":\"请稍后重试\"}",
    "policy": {"response_headers": [{"name": "Retry-After", "value": "5"}]}
  }]
}
```

- `error_pages[].status` 和命名路径的 `status` 均限 400–599。省略前者时采用命名路径的状态码。内部错误处理只执行一次，不能指向另一组代理或再次重写。
- `status_body` 按字面值输出，限 128 KiB。支持 `text/plain`、`text/html` 和 `application/json`，可选 UTF-8 字符集。导入时带变量的正文需人工处理。
- `intercept_errors` 沿用上层设置。原有站点省略时默认拦截匹配的上游错误。导入 Nginx 错误页默认使用 `"off"`，显式指定 `proxy_intercept_errors on` 才会拦截。路径配置 `replace_error_pages: true` 时整组替换上层错误页，导入带独立 `error_page` 的路径时自动开启。

`compression` 可同时打开 `gzip` 与 `brotli`。`level` 为 1–9，默认 4。`min_bytes` 按已知的 Content-Length 判断，`types` 为 MIME 类型数组，可使用 `text/*`。跳过已编码、分段、禁止转换的响应及 SSE、gRPC。静态服务还会优先协商与源文件同样新或更新的 `.gz` 和 `.br` 资源。

代理缓存默认关闭。在网站编辑器的「网关策略 → 响应与缓存 → 代理缓存」中选择策略。建议先对确认可公开共享的路径开启。路径默认沿用站点设置，选择「关闭代理缓存」可以单独排除该路径。

| 策略 | 配置示例 | 源站未声明有效期时 |
| --- | --- | --- |
| 关闭代理缓存 | `{"cache":{"ttl":0}}` | 每次回源 |
| 智能缓存 | `{"cache":{"ttl":0,"smart_ttl":300}}` | 每次回源 |
| 固定有效期 | `{"cache":{"ttl":300}}` | 符合条件时最多缓存 300 秒 |

智能缓存依次采用源站的 `s-maxage`、`max-age`、`Expires`，结合 `Age` 和 `Date` 扣除已过去的时间，再用 `smart_ttl` 限制剩余秒数。例如上限为 300 秒，源站返回 `max-age=120` 且已过 20 秒，节点最多再缓存 100 秒。有效期为零、已过期或相关标头有歧义时不缓存。源站按用户返回不同内容时，即使设置了有效期，也应在该路径关闭缓存。

同一节点上，相同缓存键的并发请求最多等待首个请求 1 秒。只有完整写入的响应才能复用。等待超时或首个响应不能缓存时，请求各自回源。每个智能缓存最多跟踪 1024 个正在回源的键。

各节点独立使用内存 LRU 缓存。`stale` 为上游传输错误或 502、503、504 时允许额外使用旧内容的秒数，默认 0。源站指定 `s-maxage`、`must-revalidate` 或 `proxy-revalidate` 时不延用。默认容量 `max_mb` 为 32 MiB，最大 512 MiB。默认单对象 `object_kb` 为 1024 KiB，最大 16384 KiB。独立设置缓存的路径有单独预算，配置时需合计内存。

- 仅缓存符合条件的 HTTP 代理 GET 200。携带 Cookie、授权凭据、条件请求、Range、外部认证、站点登录、访客双向 TLS、粘性会话、DLP 或动态加密等场景绕过。响应带有 Set-Cookie、private、no-store、no-cache 或未支持的 Vary 维度时不存储。
- `key` 在域名、请求目标、路由、内容协商和自定义请求头等字段之外附加隔离维度。若源站根据其他标头或客户端属性返回不同内容，应配置相应的键或禁用缓存。
- 响应头 `X-MoGate-Cache` 可显示 `MISS`、`HIT`、`BYPASS` 或 `STALE`。运行详情可清理当前站点的所有本机缓存及计数，清理前已开始回源的请求无法回填刚清空的数据。更改站点配置或重启进程后需重新预热。

## 静态目录与应用网关

公开文件放在服务账号可读的独立绝对目录。静态目录不能与墨关数据目录重叠。不要将项目仓库、备份、上传脚本或凭据放入公开目录。静态服务限制隐藏文件、目录内符号链接、特殊文件和 PHP 源文件。`autoindex` 默认关闭，启用后最多列出 2000 项。`cache_seconds` 控制浏览器对静态资源的缓存，与 HTTP 回源缓存分开。

`index` 是首选首页，`indexes` 按顺序补充最多 15 个候选。`try_files` 最多 16 项，依次检查 `$uri`、`$uri/`、带后缀的路径或静态绝对路径。最后一项可为内部 URL 路径、`@名称`、`=403` 或 `=404`。`spa` 仅对无扩展名路径回退首页，与 `try_files` 互斥。

### PHP-FPM 示例

```json
{
  "name": "PHP 应用",
  "domains": ["php.example.com"],
  "listen_port": 18082,
  "mode": "observe",
  "enabled": false,
  "routes": [
    {"path": "/", "root": "/srv/blog/public", "index": "index.php", "indexes": ["index.html"],
      "try_files": ["$uri", "$uri/", "/index.php?$query_string"]},
    {"path": "\\.php$", "regex": true,
      "app": {"protocol": "fastcgi", "address": "unix:/run/php/php-fpm.sock", "root": "/srv/blog/public"}}
  ]
}
```

墨关通过 `app.address` 连接已有应用进程，可填写固定主机和端口或 `unix:/绝对路径`。PHP-FPM 与墨关需能用相同绝对路径访问脚本。文件不存在时返回 404。指定 `app.script` 可限定目录内的相对 PHP 入口，如 `index.php`。只允许执行可信站点脚本，上传目录应单独隔离。

`app.protocol` 也支持 `uwsgi` 和 `scgi`。例如用 `{"protocol":"uwsgi","address":"127.0.0.1:3031"}` 替代 `app` 对象，并将外层路径改为匹配应用请求的前缀。额外参数放在 `params` 数组，使用 `name` 与 `value`。标准请求信息由网关生成，禁止覆盖脚本文件、正文长度等受保护字段。每个请求单独连接应用服务。应用需要 HTTP 协议时应选择普通代理上游。

## TCP、UDP 和 TLS 透传

```json
{
  "name": "内网 TLS 透传",
  "listen_port": 18443,
  "enabled": false,
  "stream": {
    "protocol": "tcp",
    "sni": [
      {"name": "api.example.com", "target": "127.0.0.1:19443"},
      {"name": "*.example.com", "target": "127.0.0.1:20443"}
    ],
    "allowed_cidrs": ["127.0.0.1", "192.0.2.0/24"],
    "connect_timeout_sec": 5,
    "idle_timeout_sec": 300,
    "max_sessions": 1024
  }
}
```

```json
{
  "name": "内网 UDP 服务",
  "listen_port": 15353,
  "enabled": false,
  "stream": {
    "protocol": "udp",
    "target": "127.0.0.1:15354",
    "allowed_cidrs": ["127.0.0.1"],
    "idle_timeout_sec": 30,
    "limit_rate_kb": 512
  }
}
```

四层转发不解密流量，不提供 HTTP WAF、页面认证、HTTP 访问日志或内容缓存。其访问控制按直接连接的来源地址执行。`allowed_cidrs` 为空会允许所有来源。默认连接超时 5 秒，TCP 空闲超时 300 秒，UDP 空闲超时 30 秒。`max_sessions` 默认 1024，每条规则最多 65536 个会话。`limit_rate_kb` 按单个会话各方向分别限速，单位 KiB/s。

普通 TCP 和 UDP 必须配置 `target`。TCP 添加 `sni` 后只接受能解析 TLS ClientHello 的连接，按完整域名、最长通配后缀、默认目标依次选择，未配置默认目标时拒绝不匹配的连接。原握手字节透传给上游，目标服务提供证书。UDP 以客户端 IP 和端口区分会话。

TCP 与网站主端口或明文跳转监听互斥，UDP 与同端口 HTTP/3 互斥。不同传输协议可独立使用同一个端口号。更新四层规则会终止该规则原有会话，未修改的规则保留会话。启用前检查对应节点端口和网络防火墙。

## 站点与仪表盘流量统计

主控和节点升级至 v1.5.3 后，节点会自动上报流量统计。若主控反向代理限制路径，需允许节点访问 `POST /api/v1/fleet/traffic`。无需开放节点入站端口，也无需启用访问日志。

- 「防护站点」显示各站点最近 24 小时的请求量、拦截量与拦截率。域名组按当前筛选范围合计，折叠后仍可查看。全网部署的站点在筛选具体节点时只统计该节点。
- 「态势大盘」可切换全网、本机和指定节点。全网统计包含主控本机及正常上报的节点。拦截率按总拦截数除以总请求数计算。观察模式中的攻击事件不计为实际拦截。
- 「暂无数据」表示尚未收到完整报告或数据已过期，请检查节点版本、策略同步、最近心跳及主控反向代理。「部分统计」表示还有节点未上报，显示的合计仅涵盖可用来源。节点重新上报后，已保留的历史数据会重新计入。
- 节点通常每 10 秒同步一次。首次升级会补传本地仍保留的近 7 天记录，实际可查看的历史还取决于主控与节点的保留期限。

## 远程运行详情

主控和提供服务的节点都升级到 v1.5.2 或更高版本后，在主控「防护站点」中找到对应域名和端口，打开「运行详情」。部署到全网的站点可在抽屉顶部切换节点。节点沿用现有 HTTPS 心跳连接方向，无需开放额外入站端口。如果主控使用反向代理路径白名单，请允许节点提交 `POST /api/v1/fleet/runtime`。

1. 先核对节点名称、最近心跳及已应用版本。同步失败时查看节点错误中的具体地址和端口。节点可能仍使用上一版配置，报错端口可能属于同节点的其他站点。
2. 核对监听地址和协议。监听中表示该节点的墨关进程已加载对应站点并持有监听套接字。域名解析、防火墙、CDN 和公众网络可达性需要另行验证。
3. 查看分路径回源健康和缓存统计。健康检查未开启或尚无结果时显示「未探测」。受管节点的详情按心跳更新，通常需等待约 10 秒。最近采样时间以主控接收报告为准。
4. 在「运行详情」中点击「查询日志」读取服务节点最近的 HTTP 访问记录，可按关键词及状态码筛选。点击某一行的「详情」可查看来源 IP、User-Agent、请求 ID、状态、流量与回源耗时。远程列表和导出不带 User-Agent。主控与节点均升级到 v1.6.9 后，打开详情时只向该节点读取选中记录的 User-Agent，仍不传输查询参数和自定义日志行。日志可能含有个人信息，请按需查询和导出。

## 监听地址与真实 IP

网站的 `listen_addresses` 可包含多个地址，例如 `["192.0.2.10","2001:db8::10"]`。同一端口、同一域名可在不同地址绑定独立站点。Nginx 裸端口对应 IPv4 通配地址 `0.0.0.0`，`[::]:端口` 对应 IPv6 通配地址 `::`。清空地址列表会恢复默认监听范围。通配地址不能与覆盖范围内的指定地址混用。HTTPS 和 HTTP/3 需使用相同地址集合。绑定失败会保留当前运行配置。仅绑定非回环 IP 时，本机回环自检不可用。

从 `http`、`server` 导入 `set_real_ip_from`、`real_ip_header` 和 `real_ip_recursive` 后，站点单独使用 `web.real_ip`。站点定义的可信代理列表整体替代上层列表。单个地址转换为 /32 或 /128，默认头为 `X-Real-IP`。直连来源匹配可信网段时才读取该头，默认取最后一跳，递归模式从右向左查找首个不可信地址，遇到无效值即停止。路径级真实 IP、主机名代理和 PROXY 协议需手动处理。

## 访问日志与模块

`web.access_log: {}` 开启访问日志，移除此对象关闭。日志涵盖匹配到该 HTTP 站点的正常请求、错误响应和拦截请求。握手失败、无匹配站点和早于站点匹配结束的请求不会产生站点访问记录。

- 按站点写入数据目录下的 `access/<站点 ID 摘要>/*.jsonl`。按 UTC 日期或大小轮转，默认 `rotate_mb: 32`、`keep_days: 7`、`keep_files: 14`。配置范围分别为 1–1024 MiB、1–365 天和 1–100 个文件。在「监控 → 访问日志」可跨站点和节点查询，按来源国家或地区、请求方法、时间、关键词和状态码筛选。各站点实例独立翻页，每次最多扫描 8 MiB、返回 100 条，支持导出当前显示的各页。没有匹配记录时仍可点「更早记录」继续搜索。高级筛选及翻页需要主控与节点同步升级。
- 新记录可通过 `event_id` 查看关联攻击事件。多次请求可能合并到同一事件，攻击事件中保留代表请求。未开启访问日志、路径排除、历史记录无关联字段或已过保留期时，关联查询可能没有结果。
- `stdout: true` 同时写标准输出，便于交给外部日志采集器。`format` 留空时使用 JSON，自定义时文件内仍保留 JSON 并增加 `line` 字段，标准输出使用自定义文本。支持 `$uri`、`$upstream_http_x_request_id`、`$time_iso8601`、`$request_id`、`$remote_addr`、`$host`、`$request`、`$request_method`、`$request_uri`、`$status`、`$request_length`、`$body_bytes_sent`、`$request_time`、`$upstream_addr`、`$upstream_response_time`、`$upstream_cache_status` 和 `$http_user_agent`。长度统计不含头部，耗时按秒输出。
- 导入自定义模板会开启 `limit_client_fields`。未引用访客 IP、查询串或用户代理时，结构化记录会相应清空字段或去掉查询串。路径上的 `access_log off` 关闭匹配该路径后的访问日志，防护事件仍按原策略记录。若希望保留 IP 和 UA 并省略查询串，保持此开关开启，在模板中使用 `$remote_addr`、`$http_user_agent` 和 `$uri`，避免使用 `$request_uri` 和 `$request`。变更只影响新记录。
- URI 中常见令牌、密码等查询字段会脱敏。请勿在路径、自定义参数或 User-Agent 中放入机密信息。队列容量 4096，写入跟不上时丢弃日志并增加计数，避免阻塞业务。访问记录和缓存均保存在本机，未纳入配置备份。
- `web.modules` 按顺序启用已注册模块。内置 `request_id` 为请求和响应设置 X-Request-ID，`deny_trace` 拒绝 TRACE。开发者可在进程初始化时调用 `proxy.RegisterHTTPModule(name, fn)` 注册可信的 Go 函数，签名为 `func(http.ResponseWriter, *http.Request) bool`。返回 false 表示模块已完成响应。自定义模块须编译进服务，控制台不加载外部脚本或 Nginx 二进制模块。

## 导入与切换

1. 保存原配置和独立回退方案。通过「从 Nginx 导入」粘贴配置或上传文件。也可用 `sudo mogate-ctl import-nginx --dry-run` 预览本机配置。默认每个站点占一行，相同警告只显示一次，需核对的指令保留文件名和行号。使用 `sudo mogate-ctl import-nginx --dry-run --verbose` 查看扫描文件、路径分流、真实 IP 和逐条转换结果。粘贴模式不会访问服务器上的 `include` 文件。扫描模式按原位置展开引用，遇到缺失、循环或过大的引用会告警。
2. 查看站点、上游、路径和每条指令的转换结果。`converted` 表示已转换，`changed` 表示行为有差异，`skipped` 需手动复核，`unsupported` 表示该配置无法安全转换。核对域名、证书、部署节点、ACL、目标路径和尾斜杠。保留未迁移配置的原服务，直到对应行为完成验证。
3. 迁移支持常用 `location`、`root`、目录 `alias`、`index`、`try_files`、`rewrite`、`return`、`map`、`upstream`、代理、日志、应用协议和有限的 `stream` 配置。固定认证 URL 可从专用的精确内部路径转换。域名与监听地址集合均相同的简单 HTTP 跳转可并入 443 站点。嵌套路径、动态回源地址、复杂条件和任意第三方模块需要单独处理。配置转换不会搬运应用文件或自动启动应用进程。四层导入可保留一组允许来源后接 `deny all` 的规则，以及 `hostnames` 映射中的域名和前置通配符。混用多层来源限制或上下行不同限速时请手动核对。参考 [Nginx 四层访问控制](https://nginx.org/en/docs/stream/ngx_stream_access_module.html)和[四层域名映射](https://nginx.org/en/docs/stream/ngx_stream_map_module.html)。
4. 使用 `sudo mogate-ctl import-nginx --drafts --dry-run` 查看待核对项。去掉 `--dry-run` 并确认后会保存可导入项和禁用草稿。管理员在站点编辑器核对差异后才能启用草稿。冲突和不支持的配置仍会跳过。在空闲端口逐个验证首页、静态资源、API 查询与上传、长连接、认证拒绝、错误页、跳转、缓存和证书。检查上游收到的 URI、Host 和相关标头。四层服务额外检查允许与拒绝来源、SNI 目标和超时。确认后再调整流量入口，保留原配置供回退。

### 宝塔 Nginx

在节点运行 `sudo mogate-ctl import-nginx --drafts --dry-run --verbose`。扫描 `/www/server/panel/vhost/nginx/` 中的站点时，相对引用从 `/www/server/nginx/conf/` 解析。自定义安装可用 `--path` 指定实际的 `nginx.conf`，后续相对引用跟随该主配置所在目录。文件缺失时请核对路径，站点内未展开的引用仍会阻止导入。

- 80 和 443 的监听地址一致时，可将常见的同域强制 HTTPS 模板合并为跳转入口。按报告核对额外端口和验证路径。宝塔 $isRedcert 完整模板分开导入 80 和 443，保留 HTTP 验证目录和各端口的监听地址。精确的同域 497 跳转映射为 web.redirect_497。仅显式绑定域名可以跳转，不使用默认站点或通配符兜底。
- 证书验证路径的 `allow all` 可与静态目录一起迁移。只有这条指令且没有明确目录时，草稿会将该路径设为 404。墨关不会执行宝塔的证书验证 Lua 脚本，启用前请核对自动证书或本地证书。
- 核对条件拒绝规则、可信代理网段和未迁移的模块。导入含条件 403 或 404 的站点前，主控与节点都应使用支持该规则的版本。

### 从受管节点提交到主控

1. 将主控升级到 v1.5.0 或更高版本，再升级目标节点。主控通过反向代理提供服务时，确认代理允许 `POST /api/v1/fleet/import-nginx`，转发节点身份和认证请求头，并按需配置请求体上限。仅信任可接触站点及密钥的主控与 HTTPS 终止代理。
2. 在运行 Nginx 的节点执行 `sudo mogate-ctl fleet status` 和 `sudo mogate-ctl import-nginx --certs --dry-run`。核对首行的受管节点 ID 与主控地址。预览只发送监听信息用于检查冲突，不上传证书、私钥或路由。未显示受管节点时先检查接入状态。
3. 在节点运行 `sudo mogate-ctl import-nginx --certs`。确认后会提交可导入的站点、路由和已读取的证书私钥。省略 `--certs` 则不从本机导入证书。需要保存待核对项时加 `--drafts`。使用 `--yes` 会跳过交互确认，包括密钥传输提示，请先核对预览。
4. 收到主控保存数量和策略版本后，打开主控「站点管理」，按目标节点查看禁用站点。节点通过后续心跳获取策略，导入命令不会重启节点或停止 Nginx。核对监听地址、回源、证书与续期安排后再切换流量。节点不允许直接启用站点。
5. 若未收到明确回执，先检查主控站点列表并重新预览。已保存的相同监听会显示冲突。主控连接失败时不会改成本地导入。升级不会自动搬移旧版节点的本地配置，需按原 Nginx 配置重新预览。

详细接口见 [API 契约](API_SPEC.md#3-防护站点管理-apiv1sites)。迁移语义可参考 [Nginx 核心模块](https://nginx.org/en/docs/http/ngx_http_core_module.html)、[变量映射](https://nginx.org/en/docs/http/ngx_http_map_module.html)和[认证子请求](https://nginx.org/en/docs/http/ngx_http_auth_request_module.html)。应用协议实现参考 [FastCGI](https://fastcgi-archives.github.io/FastCGI_Specification.html)、[uWSGI](https://uwsgi-docs.readthedocs.io/en/latest/Protocol.html) 和 [SCGI](https://python.ca/scgi/protocol.txt)。

## 本地验证

```sh
go test ./... -count=1
go test -race ./... -count=1
go vet ./...
npm --prefix web run typecheck
```

可选的集成测试需要 Docker 和可访问测试镜像的网络环境。脚本为生成的样例分配本机回环端口并在结束后停止容器。uWSGI 测试仅在临时容器内安装 Debian 软件包。

```sh
bash scripts/test-nginx.sh
bash scripts/test-php-fpm.sh
bash scripts/test-uwsgi.sh
```

Nginx 对照测试比较相同请求的状态、内容响应正文以及重定向的 Location。站内跳转按同一站点下的路径和查询串比较，忽略测试容器的端口。各产品自行生成的重定向提示页 HTML 不要求一致。这些样例只覆盖列出的场景，迁移时仍需验证实际业务配置。


### 宝塔兼容选项

站点的 `web.baota_compat` 默认关闭。开启后包含同域 497 跳转，并允许显式的 `/.well-known/` 静态路径从站点根目录下的同名目录提供普通文件。隐藏子路径、符号链接和目录列表仍不可读。导入器不执行 Lua。

仅当宝塔原配置先跳转、后校验回源请求时，在对应 HTTP 80 站点单独开启 `web.baota_redirect_first`。默认关闭。只有显式域名匹配、路径实际选中无条件的 `^~ /`，且目标为 `301 https://$host$request_uri` 时才会在防护检查前直接返回跳转。不会向后端发送请求。含 `/.well-known/` 的路径、带外部鉴权的路径及 HTTPS 仍按常规流程处理。

单层可信反代可在本站 `web.real_ip` 设置 `header: X-Forwarded-For`、`recursive: false` 和已核实的回源 CIDR。只有可信直连地址提供的最右侧地址会被采用。不同监听需分别设置，未覆盖的站点继续使用全局策略。
转发链只保留可信代理段和解析出的客户端地址。宝塔的 REMOTE-HOST 模板补充 X-Real-Port，固定的 X-Forwarded-Ssl on 模板按 HTTPS 回源标记处理。TLS 版本、会话、早期数据和 QUIC 实现沿用墨关默认值，宝塔统计插件仍需单独处理。

### 合并宝塔 HTTP 和 HTTPS 入口（v1.5.14）

在已升级的主控上用本地命令预览。只支持同一受管节点、单域名、已启用防护、手动证书且策略一致的 80 / 443 配对。先升级节点，核实节点状态和策略版本。请在维护窗口内暂停对目标站点的并发编辑。

```sh
mogate merge-panel --db /var/lib/mogate/mogate.db --node NODE_ID --revision REVISION example.org
```

确认预览后，在域名前加上 `--apply-backup /安全目录/新备份文件.json`。备份含站点密钥及关联规则，必须使用受保护的本机目录。命令独占创建权限 0600 的备份，单事务更新受管站点、折叠成对的域名排除绑定并递增策略版本。任何不兼容配对都会阻止整批提交。核对节点应用回执、监听和路径响应。历史流量保留旧站点 ID。回退时先恢复备份中的原站点及受影响规则并递增策略版本，等待节点应用再降级程序。

- HTTPS 保留原站点 ID。合并后停用、维护和保护设置对两个入口生效，Discourse 仍只复核 HTTPS。原来只在根路径做 301 的 HTTP 入口继续保留验证目录和原有两条 OAuth 发现路径，其余配对共享业务路由。新增 HTTPS 业务路径不会自动变成跳转型 HTTP 的例外。
- WAF 敏感文件与目录保护默认关闭。启用时沿用原正则的优先顺序和 403、404 状态，精确路径和优先前缀先匹配。观察或旁路时仍保留原本地拒绝。默认上游专用策略保留根代理的优先前缀、请求头和超时，不应用到其他路径。
