# 墨关 MoGate 前后端接口契约 (API_SPEC)

所有接口均以 `/api/v1` 为前缀，返回统一的 JSON 包装格式：

```json
{
  "code": 0,
  "message": "ok",
  "data": {}
}
```
非 0 表示错误（HTTP 状态码同步反映 400/401/403/404/500），错误信息置于 `message`。

## 1. 认证 (`/api/v1/auth`)
- `POST /api/v1/auth/login`
  - Req: `{ "username": "admin", "password": "..." }`
  - Res `data`: `{ "token": "<jwt>", "expires_at": "2026-...", "user": { "username": "admin", "role": "admin", "must_change_password": true } }`
- `GET /api/v1/auth/me` (Header: `Authorization: Bearer <token>`)
  - Res `data`: `{ "username": "admin", "role": "admin", "must_change_password": true }`
- `PUT /api/v1/auth/password`
  - Req: `{ "old_password": "...", "new_password": "..." }`
  - 新密码至少 8 个字符、最多 72 字节，且不能与当前密码相同。成功后 `data` 返回新的 `{token, expires_at, user}`，客户端应立即替换旧令牌。

登录和查询当前用户时，`must_change_password` 为可选字段，省略表示无需改密。为 `true` 时，受保护接口仅允许 `GET /auth/me` 与 `PUT /auth/password`，其余请求返回 HTTP 403 和“首次登录必须先修改初始密码”。

> 注：除 `/api/v1/auth/login`、`/api/v1/health`、`/internal/echo` 外，其余 `/api/v1/*` 均校验 Bearer Token（SSE `/api/v1/events/stream` 支持 query `?token=<jwt>` 鉴权）。

## 2. 实时态势大盘 (`/api/v1/dashboard` & SSE)
#### AI 爬虫与引流

`GET /api/v1/dashboard/ai-traffic?range=24h&site_id=site-1&platform=OpenAI`

三个筛选项均可省略。`range` 接受 `1h`、`6h`、`24h`（默认）、`7d`，按分钟统计，包含当前未结束的分钟。省略 `site_id` 或 `platform` 时汇总对应维度的全部数据。时间范围不合法返回 400，未知站点或平台返回 404。

- `data.start`、`data.end` 为 UTC 时间。`platforms` 为平台键列表。选中平台仅过滤 `items`，不改变站点采集覆盖数。
- `sites[]` 返回当前 HTTP 站点的 `id`、`name`、窗口内的网关请求数 `requests`、已具备新统计的请求数 `observed`、首末采集分钟 `first` 和 `last`（无记录为 null）。`missing=true` 表示有节点未及时上报或策略未同步，保留已收到的历史小计。未采集的请求无法判定是否为 AI 流量。
- `items[]` 按 `site_id`、`platform`、`kind`、`bot` 分组，数值为零的可选字段会省略。爬虫类型沿用 `search`、`training`、`user`、`other`。`requests` 含全部匹配的 UA，多个标记按首个计一次，防护策略仍检查全部标记。`verified` 为启用核验时匹配到来源网段的子集，`success` 为未经处置的 2xx 或 304，`blocked` 包括实际拦截及人机验证。演练请求不纳入这些分类。
- `kind=referral` 无 `bot`。引流落地次数为 `requests - tagged`，按 Referer 的完整域名或子域归因。`tagged` 是无 Referer 且仅凭 `utm_source` 归因的次数。爬虫优先分类，普通浏览器只统计顶层 GET 导航返回 200 的 HTML 页面，排除预取、附件和已知自动化客户端。每次落地计一次，不做会话或访客去重。来源可伪造或被隐藏，CDN 未回源流量不可见。
- 采集独立于访问日志与 Vibe 防护开关，不保存原始来源网址、查询串、IP 或 UA。主控和受管节点升级后随分钟流量快照同步 `timing.ai_observed` 和 `timing.ai`，保留期跟随原有流量计数，远程最长 7 天。旧日志不回填。

#### 概览

- `GET /api/v1/dashboard/overview?range=24h` (`range`: `1h` | `6h` | `24h` | `7d`)
  - 可选 `node_id`。省略时统计本机和可用节点，`local` 仅统计主控本机，其他值定位到单一受管节点。流量与拦截量来自请求计数，攻击事件独立统计。平均延迟按请求量加权，`kpi.qps` 为本机和所选节点约 2 秒的完成请求速率之和。远端按最近一次有效心跳取样，节点之间的采样时刻可能不同。
  - `kpi.minute_at` 为上一自然分钟的起点。`minute_qps` 为该分钟已上报的请求数除以 60，`peak_minute_qps` 为所选范围内已结束分钟的最高平均速率。`traffic_state=partial` 时只代表可用来源，`unavailable` 时不展示速率。
  - v1.6.1 起，`top_ips` 与 `kpi.unique_attack_ips` 排除本机回环（含 IPv4 映射地址）。`excluded_ip_hits` 按重复命中次数汇总被排除的事件。原始事件、路径、引擎和拦截总量保留。手动、事件快捷封禁和智能封禁确认拒绝回环 IP 及完全位于回环范围内的网段，返回 HTTP 400。
  - `kpi.avg_latency_ms` 沿用全部请求的平均完整耗时。可选 `timing` 仅覆盖启用新采集后的已结束请求，覆盖数为 `normal + websocket + sse + long_poll`。无样本时省略整个对象，分母为零时对应的数值占位不代表实测为零。历史 504 不重新归类。
  - `normal` 为普通请求数，`avg_ms` 是从匹配站点后到请求处理结束的完整平均。P50、P95、P99 取全范围合并直方图后对应分位的桶上界（微秒起步，每翻倍 16 桶）。`waf_ms` 按 `waf_samples` 计算请求侧检查平均值，含检查时的请求体读取。`origin_ms` 按 `origin_samples` 计算各次回源至响应头或失败的累计平均，含重试。两个阶段不包括响应正文转发，不能相加当作完整耗时。
  - 成功升级的 WebSocket、响应类型为 `text/event-stream` 的 SSE 和 Discourse `/message-bus/{id}/poll` 长轮询单独计数，`avg_long_ms` 仅对这些连接计算平均持续时间。普通慢请求仍纳入普通请求统计。
  - `client_closed` 和 `gateway_timeout` 统计所有新样本中的 499 与 504。下游在最终响应前取消时记录 499（仅日志和统计），该下游也可能是 CDN 或其他代理。回源超时或上游返回 504 时记录 504。最终响应已提交时保留已发送的状态码。
  - `traffic_state` 取值为 `ready`、`partial` 或 `unavailable`。分别表示统计范围完整、仅部分来源可用和暂无数据。最后一种状态下数值字段保留兼容占位值，请勿将其显示成实际零流量。节点心跳和完成上报时间均需在 45 秒内，统计策略版本需与主控一致。
  - Res `data`:
    ```json
    {
      "traffic_state": "ready",
      "kpi": {
        "total_requests": 128450,
        "blocked_requests": 3412,
        "unique_attack_ips": 186,
        "active_bans": 42,
        "qps": 34.5,
        "block_rate": 2.66,
        "avg_latency_ms": 2.4
      },
      "excluded_ip_hits": 14,
      "timing": {
        "normal": 1000, "avg_ms": 20, "p50_ms": 10.24, "p95_ms": 49.152, "p99_ms": 98.304,
        "waf_samples": 980, "waf_ms": 0.48, "origin_samples": 954, "origin_ms": 16.8,
        "websocket": 1, "sse": 2, "long_poll": 6, "avg_long_ms": 15200,
        "client_closed": 4, "gateway_timeout": 1
      },
      "timeline": [
        { "timestamp": "2026-12-26T16:00:00Z", "requests": 4200, "blocked": 112 }
      ],
      "attack_types": [
        { "type": "SQLi", "count": 1240 },
        { "type": "XSS", "count": 830 },
        { "type": "RCE", "count": 210 },
        { "type": "LFI", "count": 320 },
        { "type": "CC", "count": 512 },
        { "type": "Scanner", "count": 300 }
      ],
      "engine_breakdown": [
        { "engine": "coraza", "label": "Coraza WAF", "count": 2150 },
        { "engine": "crowdsec", "label": "CrowdSec", "count": 640 },
        { "engine": "cc", "label": "CC 防护", "count": 480 },
        { "engine": "openappsec", "label": "open-appsec ML", "count": 112 },
        { "engine": "ipfilter", "label": "IP 黑名单", "count": 30 }
      ],
      "top_ips": [
        { "ip": "203.0.113.45", "country": "CN", "city": "Shanghai", "count": 245, "last_seen": "2026-12-26T17:10:00Z", "banned": true }
      ],
      "top_paths": [
        { "site_name": "默认演示站点", "path": "/api/login", "count": 412 }
      ],
      "geo_distribution": [
        { "code": "CN", "name": "中国", "count": 1520 },
        { "code": "US", "name": "美国", "count": 680 }
      ]
    }
    ```
- `GET /api/v1/events/stream?token=<jwt>` (`Content-Type: text/event-stream`)
  - Event `metrics_tick` (每 2s):
    ```json
    { "qps": 18.5, "blocked_ps": 1.2, "cpu_percent": 6.4, "memory_rss_mb": 142.8, "timestamp": "..." }
    ```
  - Event `attack_event` (实时拦截触发): 返回与攻击列表单条结构一致的 `AttackEvent` JSON。

## 3. 防护站点管理 (`/api/v1/sites`)
Site 对象：
```json
{
  "id": "site-1",
  "name": "主站业务",
  "domains": ["demo.local", "localhost"],
  "listen_port": 8080,
  "upstream": "http://127.0.0.1:9443/internal/echo",
  "tls_enabled": false,
  "cert_pem": "",
  "key_pem": "",
  "mode": "protect",
  "engines": {
    "coraza": true,
    "crowdsec": true,
    "openappsec": false,
    "cc": true
  },
  "enabled": true,
  "traffic_state": "ready",
  "requests_24h": 1230,
  "blocked_24h": 45,
  "created_at": "...",
  "updated_at": "..."
}
```
- `GET /api/v1/sites` -> `data: { "items": Site[] }`。列表中的 `traffic_state` 含义同仪表盘。可选参数 `traffic_node_id` 仅改变全网部署站点的 24 小时统计范围，省略或传 `*` 表示汇总，`local` 表示本机，传节点 ID 表示该节点。响应仍含所有站点。
- `POST /api/v1/sites` -> 创建站点，返回 `Site`
- `PUT /api/v1/sites/:id` -> 更新站点，返回 `Site`
- `PATCH /api/v1/sites/:id/mode` -> Req: `{ "mode": "protect"|"observe"|"bypass", "engines"?: {...} }`
- `DELETE /api/v1/sites/:id` -> 删除站点

### 3.1 路径分流与静态托管

`POST /api/v1/sites` 和 `PUT /api/v1/sites/:id` 接受可选的 `routes` 数组。以下请求创建一个暂未启用的混合站点。

```json
{
  "name": "业务前端",
  "domains": ["app.example.com"],
  "listen_port": 8080,
  "enabled": false,
  "mode": "observe",
  "upstream": "",
  "upstreams": [],
  "routes": [
    {"path": "/", "root": "/srv/app/dist", "index": "index.html", "spa": true},
    {"path": "/assets/", "root": "/srv/app/dist", "cache_seconds": 86400},
    {"path": "/files/", "root": "/srv/public", "alias": true},
    {"path": "/api/", "strip_prefix": true, "upstreams": [
      {"url": "http://127.0.0.1:9000/v1/", "weight": 2},
      {"url": "http://127.0.0.1:9001/v1/", "weight": 1}
    ]},
    {"path": "/api/health", "exact": true, "upstreams": [{"url": "http://127.0.0.1:9100"}]}
  ]
}
```

- 每站最多 256 条规则。先匹配解码后的精确路径，再找最长前缀。该前缀有 `priority: true` 时直接使用，否则依次检查 `regex: true` 的 RE2 正则，均未命中则使用原前缀。查询参数通过 `when` 条件单独判断。相同字面路径上的条件规则优先于无条件规则。可选 `ignore_case` 忽略大小写。
- 每条路径在 `root`、非空 `upstreams`、`app`、`redirect` 和 `status` 中选择一个目标。支持 `redirect: {"code":308,"location":"https://new.example$request_uri"}` 和固定的 400–599 状态码。未匹配时使用站点级默认上游，缺省返回 404。默认上游与无条件前缀 `/` 互斥。PUT 省略 `routes` 保留原值，传 `[]` 清空。将原代理改为纯静态时同时传 `"upstream": "", "upstreams": []`。
- `root` 为节点绝对目录。默认拼接完整路径，上例 `/assets/main.js` 读取 `/srv/app/dist/assets/main.js`。设置 `alias: true` 后，`/files/a.pdf` 读取 `/srv/public/a.pdf`。静态服务仅接受 GET 和 HEAD，默认关闭目录列表，可通过 `autoindex: true` 开启。隐藏文件、目录内符号链接、PHP 源文件和特殊文件均受限制。
- 首选首页 `index` 默认 `index.html`，其余文件按 `indexes` 顺序尝试。`spa: true` 仅在无扩展名路径缺失时回退首页。也可改用 `try_files` 数组，最后一项为内部路径、命名路径、`=403` 或 `=404`。两种回退方式互斥。
- `cache_seconds` 取 0 到 31536000，默认 0。首页和 0 秒使用 `no-cache`。常规资源支持 ETag、Last-Modified 和 Range，可按 Accept-Encoding 选择不早于原文件的预压缩 `.gz` 或 `.br` 文件。需要响应检查的文本使用原文件、禁用分段和缓存，按站点策略执行脱敏和动态加密。
- 在站点 `web` 或路径 `policy` 中使用 `"request_headers":[{"name":"X-Origin-Verify","op":"remove"}]` 可在防护校验后、转发前清除同名请求头。`remove` 不接受非空 `value`。`Host` 和网关维护的转发链不可移除。精确跳转和回源配置见 [Web 网关示例](WEB_GATEWAY.md)。
- 代理默认保留请求路径。开启 `strip_prefix` 后，上游 URL 的路径（缺省为 `/`）直接替换匹配部分，保留查询串。上例 `/api/list?p=2` 转为 `/v1/list?p=2`，`/api/health` 则由精确规则保留原路径。`auto_slash: true` 仅适用于区分大小写、以 `/` 结尾的非根代理或应用前缀，缺少末尾斜杠时保留查询串并跳转，精确路径优先。启用后可设 `auto_slash_code` 为 301（默认）或 308（保留方法和正文）。各池独立维护健康状态，共用站点负载均衡策略和探测参数。GET 列表返回每条代理规则的节点状态。
- 静态托管、高级路由、网关策略和四层转发由管理员配置。运维员可在授权范围内调整网站防护设置，不能更改上述站点的路由、上下游绑定、启用状态或部署范围。

#### 批量管理网站

控制台以站点的第一个域名分组，同组的站点保留独立 ID、监听地址、端口、证书和回源规则。批量操作只影响明确选中的站点，别名不会重复计入。

`POST /api/v1/sites/batch` 接受 1 至 100 个不重复的网站 ID。每次只传 `enabled` 或 `mode` 之一，模式可选 `protect`、`observe`、`maintenance`、`bypass`。不支持四层转发，权限与单站操作一致。

```json
{
  "ids": ["site-a", "site-b"],
  "enabled": true,
  "expected_updated_at": {
    "site-a": "2026-12-01T01:02:03Z",
    "site-b": "2026-12-01T04:05:06Z"
  }
}
```

可选的 `expected_updated_at` 应包含全部所选 ID 和列表中的原始 `updated_at`。版本过期返回 HTTP 409，刷新后重新核对。任一目标校验失败时整批不写入。成功返回 `data.updated`，只计入实际变更的站点。受管节点按现有策略同步机制生效。

### 3.2 Nginx 导入

向 `POST /api/v1/sites/import/nginx/preview` 提交 `{"config":"server { server_name app.example.com; root /srv/app/dist; }"}`，或由管理员向 `POST /api/v1/sites/import/nginx/scan-local` 提交 `{}`。默认生成禁用、观察模式的候选项。检查 `candidates[].supported`、`recommended`、`warnings`、`conflicts` 与 `site.routes` 后，将选定的完整 `site` 对象组成 `{"sites":[...]}` 提交到 `POST /api/v1/sites/import/nginx/apply`，每批 1 至 100 项。

**Fleet 受管节点导入（v1.5.0）**　节点通过 HTTPS 调用主控 `POST /api/v1/fleet/import-nginx`。使用 `X-MoGate-Node-ID` 和 `Authorization: Bearer <节点令牌>`。目标由节点凭据决定，禁止指定其他节点或启用站点。单次请求最多 8 MiB，最多 100 个站点。

- 预检提交 `{"dry_run":true,"sites":[{"domains":["example.test"],"listen_port":80,"listen_addresses":["127.0.0.1"]}]}`。允许空数组。只发送监听相关字段，包括 TLS、HTTP/3、重定向端口或四层协议。不可上传证书和私钥。返回 `data.conflicts` 标记与已分配到该节点的站点、全局站点及同批站点冲突的下标，从 0 起算。
- 正式提交 `{"dry_run":false,"sites":[...]}`，使用非空完整站点数组。仅提交无冲突项，`enabled` 必须为 `false`。主控重新校验站点并生成 ID，批量新增、审计和策略版本递增在同一事务内完成。受管节点和全局站点的配置合计上限为 32 MiB。
- 成功返回 `data`，例如 `{"node_id":"node-example","dry_run":false,"imported":1,"policy_revision":42,"conflicts":[]}`。预检的 `imported` 为 0。HTTP 400 表示输入或配置错误，401/403 表示认证或权限问题，409 表示提交冲突或紧急防护中，413 表示超限。回执不含证书和私钥。网络中断时先重新预检，避免重复提交。

计划及候选项的 `report[]` 提供 `file`、`line`、`scope`、`directive`、`status`、`detail`。状态为 `converted`、`changed`、`skipped` 或 `unsupported`。未转换的指令需要人工核对。建议仅预选 `supported && recommended && !conflicts?.length` 的项目。普通 `proxy_pass` 不含 URI 时保留原路径，含 URI 时替换匹配部分。导入不会复制静态文件或执行 Nginx 配置。

`supported: true` 且 `recommended: false` 的待核对候选项携带 `site.import_review` 字符串数组和 `enabled: false`。原样提交会保存为禁用草稿。管理员逐项核对后，可用 `PUT /api/v1/sites/{id}` 提交 `{"import_review":[]}` 解除限制。批量导入草稿时，会在写入前重新检查与已有站点及同批配置的监听冲突。关闭自动证书申请时，可以先保存禁用的 HTTPS 站点，再上传证书或开放申请后启用。

### 3.3 网关策略与四层转发

- `listen_addresses` 为纯 IP 字符串数组。HTTP 站点最多 32 个地址，四层转发限 1 个。省略或空数组沿用默认监听范围。显式 IPv6 地址不加方括号。
- `web.real_ip` 示例为 `{"header":"X-Forwarded-For","trusted_proxies":["192.0.2.10/32"],"recursive":true}`。覆盖范围仅限当前站点。可信网段为空时使用连接来源地址。
- `rewrites[].set` 为按顺序执行的 `{"name":"dest","value":"/new"}` 数组。仅赋值时留空 `pattern` 和 `replacement`。条件跳转可用 `nginx_return: true`、`code`、`replacement` 和 `drop_query: true`，保留目标模板的查询参数。比较操作新增 `nregex` 和 `niregex`。
- 条件拒绝可使用 `{"nginx_return":true,"code":403,"pattern":"","replacement":"","when":[{"source":"$uri","op":"eq","value":"/private"}]}`。状态码限 403、404，至少提供一个条件。目标和表达式留空，省略 `drop_query`、`rematch` 和 `ignore_case`。
- `routes[].policy.access_log_off: true` 关闭选中路径的访问日志。`web.access_log.limit_client_fields: true` 使结构化日志省略自定义模板未引用的访客 IP、查询参数和用户代理。

站点 `web.cache` 和路径 `routes[].policy.cache` 支持固定有效期和智能缓存。`ttl` 与 `smart_ttl` 均为 0 到 31536000 的整数秒，最多一个为正值。原有 `{"ttl":300}` 保留固定有效期策略。`{"ttl":0,"smart_ttl":300}` 仅在源站明确声明有效期时缓存，剩余有效期上限为 300 秒。站点默认关闭，路径省略 `cache` 时继承，显式传 `{"ttl":0}` 时关闭。使用智能缓存前应先升级主控及对应节点，忽略新字段的旧节点会按 `ttl: 0` 关闭缓存。详见[缓存策略与限制](WEB_GATEWAY.md#错误页压缩和缓存)。

站点 `web` 和路径 `policy` 的 `error_pages` 可使用 `{"code":502,"named":"@unavailable","status":503}`。目标必须是返回固定 400–599 响应的命名路径。路径的 `status_body` 和 `status_content_type` 指定固定正文和媒体类型。设置 `intercept_errors: "off"` 可透传上游业务错误，设置 `replace_error_pages: true` 可在当前路径整体替换上层错误规则。详见[错误响应示例](WEB_GATEWAY.md#错误页压缩和缓存)。

网站通过 `web` 设置全站策略，通过 `routes[].policy` 设置路径级覆盖。PUT 省略 `web` 保留原值，提供对象时整体替换，`clear_web: true` 清空。访客 CA 写入 `web.client_ca_pem`，回源 TLS 写入 `web.origin_tls`。普通站点响应和脱敏备份只返回回源私钥的存在标记 `key_pem_set`。更换证书、信任设置、部署节点或增加 HTTPS 回源地址时，需重新提供 `key_pem`。

同一站点接口支持独立的 `stream` 对象，`protocol` 为 `tcp` 或 `udp`。四层站点以 `bypass` 透传，不接受 HTTP 防护模式切换。完整字段、默认值、继承规则及可提交的请求体见[网关配置与迁移指南](WEB_GATEWAY.md)。

#### 受管节点流量统计（v1.5.3）

主控在心跳响应中声明 `traffic_enabled`。受管节点应用目标策略后，通过现有节点凭据向 `POST /api/v1/fleet/traffic` 上报，主控按凭据确定节点和站点归属。每页至多 512 条、1 MiB。字段 `minute` 为整分钟起始 Unix 秒数，`latency_ns` 为该分钟的请求耗时总和。

```json
{
  "revision": 12,
  "complete": true,
  "buckets": [
    {"site_id":"site-a","minute":1798300800,"requests":50,"blocked":2,"latency_ns":120000000}
  ]
}
```

v1.6.1 的分钟桶可附带 `timing`。它包含 `normal`、`normal_ns`、`waf_samples`、`waf_ns`、`origin_samples`、`origin_ns`、`websocket`、`sse`、`long_poll`、`long_ns`、`client_closed`、`gateway_timeout` 和 `histogram`。耗时为纳秒总量，直方图只统计普通请求，键为桶序号，值为样本数。令 `u = max(0, ceil(耗时纳秒 / 1000) - 1)`，`s = max(0, bit_length(u) - 5)`，则序号为 `16 * s + (u >> s)`。旧版无分项的分钟桶只参与原有总量。新数据跟随相应的流量行清理，不改变配置库版本。

每个节点、站点、分钟只保留一份累计值，重复页面不会重复计数。最后一页标记 `complete: true`，无流量也发送完整空页。首次连接、长时间断线重连及每日校正时补发本地保留的近 7 天数据。平时按心跳增量同步。主控按本机保留期限存储，最多 7 天，移除节点会清除其流量统计。

### 3.4 运行详情

| 接口 | 返回的 data |
| --- | --- |
| `GET /api/v1/sites/modules` | `items` 为已注册的 HTTP 模块名数组 |
| `GET /api/v1/sites/:id/runtime` | `local` 表示是否在当前节点服务，`cache` 包含 `entries/bytes/hits/misses/stale`，`stream` 包含 `active/accepted/denied/upload/download` |
| `POST /api/v1/sites/:id/cache/clear` | 管理员或运维员清空本机站点缓存与命中统计，返回与 runtime 相同的结构，不修改策略版本 |
| `GET /api/v1/sites/:id/access-logs` | `items` 为按时间倒序读取的访问记录，`limited` 表示达到读取上限，`dropped` 和 `write_errors` 为进程级丢弃和写入失败计数 |

日志查询参数 `limit` 默认 100，范围 1–500。`status` 精确匹配 100–599。`q` 最长 512 字节，忽略大小写查询 IP、域名、URI、方法、上游或请求 ID。每次最多读取 8 MiB。`country` 为地区代码（按所记录 IP 查询，`LOCAL` 表示内网或本机，`ZZ` 表示未知），`method` 和 `event_id` 精确匹配。`start`、`end` 使用含时区的 RFC 3339 时间，包含边界。
返回 `next_cursor` 时，保持原站点、节点及筛选条件，原样传回 `cursor` 查询更早记录。即使当前页没有命中，也要检查下一页标记。日志轮转导致位置失效时从第一页重查。`windowed=true` 表示节点支持上述新参数。远程列表最多 100 条，筛选前去掉查询参数、自定义行及 User-Agent。缓存清理仅限本机 HTTP 站点。

远程单条详情（主控与节点均需 v1.6.9）使用同一访问日志接口、站点与节点，将记录的 `id` 传给 `detail_id`，将 `detail_cursor` 原样传给 `cursor`。省略 `limit` 或传 1，不携带其他筛选条件。按下方 `remote.state` 轮询。仅匹配的单条记录可返回已采集的 `user_agent`，查询参数和自定义行仍会省略。位置失效时请重新读取列表，历史未记录的 IP 和 UA 无法补采。本机日志可直接使用列表中的字段。

#### 远程运行监控（v1.5.2）

- 单节点站点自动定位到所属节点。全网部署的站点默认查看本机，可为运行详情与访问日志传入 `node_id` 指定某个节点。其他站点不允许跨节点查看。
- 运行详情含已应用的 `enabled`、`listeners[]`（协议、地址及 `listening`）、`origins[]`（路径、地址、`healthy`、`latency_ms` 和 `last_error`）。`healthy: null` 表示没有探测结果。回源最多 128 条，截断时 `limited` 为真。
- 远程响应含 `remote`，其中 `node_id/node_name/status/last_seen_at` 为节点信息，`applied_revision/desired_revision/sync_requested/last_error` 为节点级同步信息，`sampled_at` 为主控收到报告的时间，`message` 提供状态说明。缺少报告时不返回虚构的零值。
- `remote.state` 为 `pending` 时可每 2–3 秒重查；`ready` 后运行详情可每 10 秒重查。超过 25 秒或报告策略版本与目标不一致时标记 `stale`。其他状态为 `unsupported`（节点需升级）、`offline`（超过 45 秒无心跳）、`missing`（节点不存在）和 `error`（采集失败或超时）。日志查询只采集一次，重新查询用 `refresh=1`，轮询时省略。
- 支持监控的节点通过 `POST /api/v1/fleet/heartbeat` 声明 `runtime_capable`，从响应的 `runtime_queries` 领取本节点的待采集任务。随后使用节点凭据向 `POST /api/v1/fleet/runtime` 回传与任务匹配的报告。日志和运行指标报告上限为 256 KiB。主控仅在内存中保留短期结果。运行订阅停止刷新 35 秒后失效，日志查询有效期 35 秒。每节点最多 8 项常规运行查询和 24 项集合查询，全局共用 128 项限额，超限返回 HTTP 429。每次心跳按最早调度时间优先下发至多 8 项。
- 支持集合查询的节点在心跳中声明 `collections_capable`。主控按需下发 `collection=inventory`（限定当前分配的单个站点）或 `collection=decisions`（节点级，只读分页）。报告上限 1 MiB，需通过任务 ID、节点身份、范围和版本校验。兼容升级时先更新主控，再更新节点。
- 心跳的 `observations` 仅包含引擎运行摘要、自动证书状态和源站探测结果。主控按照当前部署关系和策略版本读取，样本超过 25 秒视为过期，心跳超过 45 秒视为离线。站点的默认源站池与各路径池均支持远程状态，`unreported=true` 表明探测数据不完整。全网部署时任一节点探测失败即显示异常，延迟取已知最大值，可用 `traffic_node_id` 查看单个节点。

每条记录包含 `time`、`id`、`ip`、`host`、`method`、`uri`、`protocol`、`status`、`received`、`sent` 和 `duration_ms`。可选字段包括 `origin`、`origin_ms`、`attempts`、`cache`、`blocked`、`user_agent` 与自定义文本 `line`。收发计数按正文的字节数统计。

## 4. 攻击日志与溯源 (`/api/v1/events`)
AttackEvent 列表项：
```json
{
  "id": "evt-xxx",
  "timestamp": "2026-12-26T17:15:22Z",
  "site_id": "site-1",
  "site_name": "主站业务",
  "client_ip": "198.51.100.24",
  "country": "US",
  "method": "GET",
  "host": "demo.local:8080",
  "uri": "/search?q=1' OR '1'='1",
  "engine": "coraza",
  "attack_type": "SQLi",
  "rule_id": "942100",
  "rule_msg": "SQL Injection Attack Detected via libinjection",
  "ml_score": 0,
  "action": "blocked",
  "status_code": 403,
  "latency_ms": 1.8
}
```
AttackEvent 详情（额外字段）：
```json
{
  "user_agent": "sqlmap/1.8",
  "matched_payload": "1' OR '1'='1",
  "headers": { "Host": "demo.local:8080", "User-Agent": "sqlmap/1.8" },
  "request_body": "",
  "raw_request": "GET /search?q=1'%20OR%20'1'='1 HTTP/1.1\r\nHost: demo.local:8080\r\n..."
}
```
Coraza 新事件的 `rule_msg` 可附带命中说明。规则 `921140` 区分请求头名称和头值，标明解码后的回车（CR）或换行（LF）。命中头值时仅显示格式安全、长度不超过 64 字节的头名，`matched_payload` 固定为 `[redacted]`。规则 `930120` 区分 Cookie 名称、Cookie 值、查询参数、请求体参数和 XML。规则 `942550` 也区分这些来源及请求路径，可附带固定的语法提示，如 `Cookie 值（引号内的方括号）`、`Cookie 名称（引号内的花括号）` 或 `Cookie 值（JSON_EXTRACT 调用）`。提示只描述匹配片段的形式，无法据此判定请求意图。Cookie 名称和值命中时，`matched_payload` 均为 `[redacted]`。规则 `942230` 在来源可确认时区分查询参数、JSON、其他请求体参数、Cookie 和 XML，并可附带条件类型，例如 `JSON 参数值（IF 比较）`。这些说明不包含参数名、Cookie 名或值，不改变原始报文的脱敏策略。旧事件不回填。聚合记录的说明只对应留存的请求样本。

请求体被拦截时，413 事件的 `rule_msg` 标明限制类型、大小和生效上限。提前拒绝时显示 `Content-Length` 声明值，限量读取时显示已读下限，完整读取后才显示实测大小。Coraza 的 `request-body` 同时列出请求体总量和非文件上限。multipart 的非文件大小包含分隔符、分段头和普通字段，解析失败时单独说明。上传防护、独立语义引擎和 gRPC 的 413 事件也会标明各自的上限，gRPC 区分请求体与解码后消息累计大小。诊断不包含上传内容，拦截快照只保留请求行和脱敏请求头。旧记录不回填。

- `GET /api/v1/events?page=1&page_size=20&engine=&attack_type=&action=&ip=&site_id=&q=&start=&end=`
  - `country`、`method`、`rule_id`、`status`、`ja3_hash`、`ja4`、`id` 和 `path` 精确匹配。`path` 不含查询串。`min_latency_ms` 是耗时下界，`engine` 可传最多 16 个逗号分隔的引擎，`order=asc|desc` 指定所有匹配结果的时间顺序。`start`、`end` 为 RFC 3339 时间，包含边界。
  - `total` 统计记录条数，`repeat_count` 表示一条记录累计的命中次数。`watermark` 是当前库的插入位置。`after` 只查在指定位置之后入库的新记录，`through` 限制到指定位置（含），适用于导出时固定范围。两者都不冻结已有记录的累计次数。恢复数据库后应重新读取位置。
  - Res `data`: `{ "items": AttackEvent[], "total": 3412, "page": 1, "page_size": 20, "watermark": 4523 }`
- `GET /api/v1/events/:id` -> `AttackEventDetail`
- `POST /api/v1/events/:id/whitelist`
  - Req: `{ "scope": "rule_path"|"ip"|"path", "note": "误报加白" }`
  - Res `data`: `{ "rule_id": "...", "message": "已加白并热重载生效" }`
- `POST /api/v1/events/:id/ban-ip`
  - Req: `{ "duration_seconds": 3600, "reason": "恶意SQL注入扫描" }` (`0` 表示永久，仅管理员可用且必须传 `confirm_permanent: true`)

## 5. 策略与规则 (`/api/v1/rules`)
- **IP 黑白名单**：
  - `GET /api/v1/rules/ip?list_type=` -> `{ "items": IPRule[] }`
  - `POST /api/v1/rules/ip` -> Req: `{ "ip_cidr": "1.2.3.4/32", "list_type": "blacklist"|"whitelist", "duration_seconds": 3600, "reason": "..." }`
  - **兼容性变更**。创建黑名单时，省略时长或传 0 均视为永久。仅管理员可操作，且需额外传 `"confirm_permanent": true`。运维员必须指定正数秒。白名单接口不变。
  - `DELETE /api/v1/rules/ip/:id`
- **Coraza / OWASP CRS 规则分类**：
  - `GET /api/v1/rules/coraza/groups` -> `{ "paranoia_level": 1, "anomaly_threshold": 5, "groups": [{ "id": "sqli", "name": "SQL 注入防护", "crs_file": "REQUEST-942", "enabled": true, "rule_count": 56, "hits_24h": 124 }] }`
  - `PUT /api/v1/rules/coraza/groups/:id` -> Req: `{ "enabled": true }`
  - `PUT /api/v1/rules/coraza/settings` -> Req: `{ "paranoia_level": 2, "anomaly_threshold": 5 }`
- **自定义可视化规则**：
  - `GET /api/v1/rules/custom` -> `{ "items": CustomRule[] }`
  - `POST /api/v1/rules/custom` / `PUT /api/v1/rules/custom/:id` / `DELETE /api/v1/rules/custom/:id`
  - CustomRule: `{ "id", "name", "enabled", "priority", "site_id", "logic": "AND"|"OR", "conditions": [{ "field", "operator", "key", "value" }], "action": "block"|"allow"|"observe"|"challenge", "status_code": 403, "generated_seclang": "..." }`
- **CC 限流策略**：
  - `GET /api/v1/rules/cc` / `POST /api/v1/rules/cc` / `PUT /api/v1/rules/cc/:id` / `DELETE /api/v1/rules/cc/:id`
  - CCRule: `{ "id", "name", "enabled", "site_id", "path_pattern", "window_seconds", "max_requests", "action": "block"|"challenge", "ban_seconds": 300 }`

## 6. 引擎中心与安全自检 (`/api/v1/engines`)
- `GET /api/v1/engines` -> 返回各引擎的运行状态、版本、内存估算、配置项与统计摘要。`coraza`、`crowdsec`、`openappsec` 的 `nodes` 数组给出每个远端节点的 `id`、`name`、报告 `state` 和已知运行 `status`。顶层运行状态仍指本机。
- 受管节点的 CrowdSec 引擎返回 `fleet_managed: true`，仅可查看。主控的 `nodes[].last_sync` 表示节点已应用的名单对应的最近一次 LAPI 同步时间。
- `PUT /api/v1/engines/crowdsec` -> `{ "enabled": bool, "lapi_url": "http://127.0.0.1:8081", "api_key": "...", "poll_interval_sec": 10, "log_feedback_enabled": true, "log_file_path": "./data/crowdsec-mogate.jsonl" }`
- `GET /api/v1/engines/crowdsec/decisions` -> `{ "items": [{ "id", "value", "type", "origin", "scenario", "duration", "created_at" }] }`
  - 不带参数读取本机。指定 `node_id` 查询远程决策，`offset` 从 0 开始、步长为 100，每页最多 100 条。按 `remote.state` 轮询，`ready` 时返回 `items`、`offset` 和 `total`。远程决策仅供查看。
- `DELETE /api/v1/engines/crowdsec/decisions/:id`
- `PUT /api/v1/engines/openappsec` -> `{ "enabled": bool, "mode": "detect"|"prevent", "confidence_threshold": 0.75, "agent_url": "", "log_ingest_path": "" }`
- `POST /api/v1/engines/openappsec/ingest` -> 接收外部 open-appsec 告警 JSON 并写入统一事件表与 SSE。
- `POST /api/v1/engines/test` -> 内置安全自检演练！
  - Req: `{ "site_id": "site-1", "vectors": ["sqli", "xss", "lfi", "rce", "scanner"] }`
  - Res `data`: `{ "results": [{ "vector": "sqli", "payload": "...", "status_code": 403, "blocked": true, "engine": "coraza", "rule_id": "942100", "latency_ms": 2.1 }] }`

## 7. 系统健康与全局设置 (`/api/v1/system`)
- `GET /api/v1/system/health` -> `{ "cpu_percent", "mem_total_mb", "mem_used_mb", "process_rss_mb", "goroutines", "uptime_seconds", "sqlite_size_mb", "version": "1.0.0" }`
- `GET /api/v1/system/settings` / `PUT /api/v1/system/settings`
  - `page_theme` 可选 `safeline`（默认，跟随系统深浅色）或 `linear`（固定暗色），用于内置拦截页、维护页、等候室和人机验证页。自定义拦截 HTML 优先。备份保留此设置，旧配置缺失或为空时使用默认值。
  - `{ "page_theme": "safeline", "block_page_title": "访问已被 墨关 MoGate 拦截", "block_page_subtitle": "...", "block_page_html": "", "log_retention_days": 30, "alert_webhook_url": "", "alert_webhook_type": "feishu"|"dingtalk"|"telegram"|"generic", "alert_enabled": false }`
- `POST /api/v1/system/settings/test-alert` -> 发送测试告警通知。


---

## 8. Sprint 4 新增契约：自动证书、等候室限流、页面动态加密

### 8.1 站点模型扩展 (`Site` 新增字段)
`Site` 对象在保留原有字段基础上，新增以下字段（均带默认值，向后兼容）：
```json
{
  "auto_tls": false,
  "cert_status": "none",
  "cert_issuer": "",
  "cert_expires_at": "",
  "waiting_room": {
    "enabled": false,
    "require_challenge": false,
    "max_concurrent": 100,
    "session_ttl_sec": 300,
    "queue_timeout_sec": 120,
    "path_pattern": "/",
    "custom_title": "当前访问人数较多，正在为您排队",
    "custom_subtitle": "墨关 MoGate 智能等候室保护中，请勿关闭页面"
  },
  "dynamic_encrypt": {
    "enabled": false,
    "encrypt_html": true,
    "encrypt_js": false,
    "anti_debug": false,
    "exclude_paths": ["/api/", "/static/"]
  },
  "waiting_room_stats": {
    "active_users": 0,
    "online_users": 0,
    "queued_users": 0
  }
}
```
- `cert_status`: `"none"` | `"manual"` | `"issuing"` | `"active"` | `"error"`

### 8.2 全局设置扩展 (`GET/PUT /api/v1/system/settings` 新增字段)
```json
{
  "auto_tls_open": false,
  "acme_email": "",
  "acme_staging": true,
  "acme_http_port": 80,
  "alert_on_attack": true,
  "alert_min_interval_sec": 60
}
```
- `auto_tls_open`: **全局总开关，控制是否开放自动申请证书功能**。为 `false` 时：
  - 前端站点弹窗中「自动申请证书」开关置灰并提示「管理员尚未开放自动证书申请，请前往系统设置开启」；
  - 后端若收到 `auto_tls: true` 的新建/修改请求且 `auto_tls_open == false`，返回 HTTP 400 错误。

### 8.3 新增与扩展接口
- `GET /api/v1/waiting-room/stats`（v1.6.0 起，需登录）
  - 返回 `data.items`，每项为带 `site_id` 的站点统计。只包含启用等候室且已启用、未旁路的 HTTP 站点。统计范围与下方独立接口一致。一次读取续订相关节点的实时上报。控制台仅在等候室页面可见时每秒读取一批，前一次请求未结束时跳过。
- `GET /api/v1/sites/:id/waiting-room/stats`
  - 通过 `PUT /api/v1/sites/:id` 单独保存入场人机验证，例如 `{"waiting_room":{"require_challenge":true}}`。新站点默认关闭，旧站点缺少该字段时按原 `bot_challenge.enabled` 初始化。此后单独修改五秒盾不改变入场设置。集群请先升级全部流量节点，旧节点不支持独立设置，可能无法应用新快照。
  - 在站点更新接口中设置 `waiting_room.exclude_routes` 可按方法和路径精确排除机器接口。例如 `{"waiting_room":{"exclude_routes":"POST /api/mcp\nGET /.well-known/oauth-protected-resource/api/mcp"}}`。每行一条，支持 GET、HEAD、POST、PUT、PATCH、DELETE、OPTIONS，方法大写，路径区分大小写，忽略查询参数。仅支持规范的非根路径，最长 512 个 ASCII 字符，整个字段最多 8192 字节。空字符串清除排除项。
  - 匹配的请求不占用或续期名额，不触发等候室入场验证。全站强制验证、单独配置的验证规则、访问控制、限流和源站鉴权仍生效。请在所有节点完成升级后再下发非空排除项。
  - 示例 `{ "site_id": "...", "enabled": true, "state": "ready", "max_concurrent": 100, "active_users": 12, "online_users": 8, "queued_users": 5, "avg_wait_sec": 8, "promoted": 3, "sampled_at": "2026-12-29T10:00:00Z" }`
  - v1.6.2 起，`online_users` 为最近 45 秒收到过前台心跳的有效通行会话数，同一节点按通行证去重，跨节点相加。统计范围内任一节点未提供该字段时汇总也省略，显示未上报。明确返回 0 表示当前未观察到有效前台心跳。
  - `active_users` 是占用容量的有效通行证数，包含临时占位和前台在线会话。`queued_users` 是仍在队列中的票据数。三者均按会话统计。同一用户使用多个浏览器可能分别计数。
  - v1.5.16 起，站点列表的 `waiting_room_stats` 与此接口采用同一口径。`ready` 表示数据完整，`partial` 表示仅含有数据的节点。其他状态下不可把数值解释为真实人数。`disabled` 表示站点或等候室未启用，`bypass` 表示站点已旁路。`pending` 表示等待上报，`unsupported` 表示节点需升级，`missing` 表示目标节点不存在，`stale` 表示策略版本不符或样本超过 25 秒，`offline` 表示节点没有心跳或已超过 45 秒。
  - 本机直接读取内存。远程节点默认每 10 秒通过认证心跳的 `rooms.sites` 上报最多 1024 个等候室的汇总数据，不传访客身份或票据。主控按节点和已应用策略版本接收，`sampled_at` 为主控接收时间。旧节点不发送 `rooms`，升级时先更新主控。
  - 全节点站点的 `reporting_nodes` 和 `total_nodes` 包含主控。人数和 `max_concurrent` 为已统计节点之和，配置项 `waiting_room.max_concurrent` 仍为每节点上限。`avg_wait_sec` 按实际排队后获准通行的会话数 `promoted` 加权，时间取最早的远程样本。列表可用 `traffic_node_id` 选取单个节点，独立统计接口始终返回整个站点。
- `POST /api/v1/sites/:id/waiting-room/clear`
  - 清空站点所有部署节点的排队队列与活跃通行槽位。主控通过下一次心跳响应的 `room_clears` 下发一次性命令，节点校验身份、站点、版本与有效期后执行，并在后续心跳的 `room_acks` 返回回执。主控收到所有目标节点的成功回执后才返回成功。全节点站点最后清空主控本机。
  - 不支持单节点清空，带 `node_id` 或 `traffic_node_id` 查询参数返回 400。数据不完整、配置变更、重复操作或节点拒绝时返回 409，同时处理的站点超过 8 个时返回 429。等待 25 秒仍未收到完整回执时返回 504。跨节点操作无法回滚，失败或超时后可能已有部分节点执行，请先核对最新统计，避免自动重试。
- `POST /api/v1/sites/:id/encrypt-preview`
  - Req: `{ "sample_html": "<!doctype html><html><body><h1>Hello</h1></body></html>", "encrypt_html": true, "anti_debug": false }`
  - Res `data`: `{ "original_bytes": 58, "encrypted_bytes": 412, "key_fingerprint": "a9f3c1e2", "encrypted_html": "<!doctype html>..." }`
- `GET /api/v1/sites/:id/cert/status`
  - 手动证书读取保存的证书信息。自动证书按站点部署范围读取节点报告，全网部署默认取最近的已知到期日，可用 `node_id` 指定实例。缺少报告时 `cert_status` 为 `unavailable`，仅收到部分报告时为 `partial`，已知证书错误优先显示。告警和安全简报按主控配置的临期阈值判断。
  - Res `data`: `{ "auto_tls": true, "cert_status": "active", "cert_issuer": "Let's Encrypt", "cert_expires_at": "2027-03-26T00:00:00Z", "last_error": "" }`
- 数据面内部路由（无需登录）：
  - `GET /__mogate_wr/presence.js` 由符合条件的受保护 HTML 页面加载。顶层页面可见时立即发送心跳，间隔为通行期的三分之一，最长 15 秒。隐藏或离开时暂停，恢复可见后立即重试。禁用脚本、CSP 限制、跳过改写的文档及纯 API 客户端可能没有在线记录。
  - 对使用严格 CSP 的页面，心跳脚本与人机验证脚本可以复用本次响应的脚本 nonce。响应须明确设置 `Cache-Control: no-store`，且 `base-uri` 仅允许本站或禁止设置。网关保留原有 CSP，仍要求策略允许同源心跳请求。
  - `POST /__mogate_wr/heartbeat` 要求同源请求、`X-MoGate-Presence: 1` 和有效通行 Cookie，成功续期返回 204。不匹配的来源或标头返回 403，方法错误返回 405，通行失效返回 409，等候室关闭或旁路返回 410。普通心跳只续期，不占新名额。上述两条内部路由不计入业务请求量和处理耗时。
  - 前台脚本收到 409 后向同一地址另发空体 POST，附加 `X-MoGate-Recover: 1`。恢复申请经过请求防护和常规排队规则。有名额或已有有效通行证时返回 204，随后用普通心跳确认。排队时返回 202，浏览器携带排队票轮询 `/__mogate_wr/status`，间隔为票据有效期的三分之一，最长 2 秒。队列已满返回 503，15 秒后重试。收到 410 停止上报。
  - 恢复过程不刷新、不跳转、不修改表单，也不拦截或重放业务请求。排队期间可以继续编辑当前页面，受保护的保存、交卷等请求仍需有效通行证。已加载旧版脚本的页面在下次正常访问时获得新逻辑。
  - 首次入场、恢复重新获准和排队获准后均临时占位 `min(15, session_ttl_sec)` 秒。首次有效心跳转为正式占位，每次心跳从接收时起续期 `min(45, session_ttl_sec)` 秒。旧配置如 300 秒无需迁移。到期即失效，读取统计或处理下一次请求时回收。只有心跳能续期。刷新、动态请求和排队轮询都不延长占位。读取字面路径 `/robots.txt`（GET/HEAD）跳过等候室。
  - 防护模式下启用 `waiting_room.require_challenge` 或全站五秒盾时，受保护路径及显式恢复须先通过站点配置的 PoW 或图形验证码。无凭证返回 429，验证前不占位、不领票。验证凭证失效时，普通心跳返回 409，轮询返回 `admitted=false, position=0` 以便重新验证。显式恢复可在原页面弹出验证，仅重试内部恢复申请。纯 API 客户端可能无法完成验证。
  - 常见资源目录（如 `/assets/`、`/static/`）下可明确识别的 GET/HEAD 静态文件以及常用图标等跳过等候室，不占位也不续期。含业务参数或类型不明的请求仍按配置判断，其他防护照常生效。
  - `GET /__mogate_wr/status`：等候室排队页轮询接口，返回 `{ "admitted": bool, "position": int, "estimated_wait_sec": int, "active_users": int, "max_concurrent": int }`，获准放行时同时写入签名 Cookie `__mogate_wr_pass`。


---

## 9. Sprint 5 新增契约：完全体 P0 + P1 能力扩展

所有新增字段均带安全默认值，兼容既有 SQLite 数据（SQLite 自动迁移至 v3）。

### 9.1 真实客户端 IP 与可信代理配置（扩展 `SystemSettings`）
`GET/PUT /api/v1/system/settings` 新增字段：
```json
{
  "real_ip_mode": "direct",
  "real_ip_header": "X-Forwarded-For",
  "trusted_proxies": ["127.0.0.1/32", "::1/128"]
}
```
- `real_ip_mode`: `"direct"`（直连 `RemoteAddr`）| `"xff"`（从右向左跳过可信代理取首个非可信 IP）| `"header"`（仅当 `RemoteAddr` 属于 `trusted_proxies` 时读取 `real_ip_header`，如 `CF-Connecting-IP` / `X-Real-IP`）。

### 9.2 离线 GeoIP 归属地与国家/地区访问控制
- 所有攻击事件自动通过内嵌离线 GeoIP 库填充 `country`（ISO 2 位代码如 `CN`, `US`, `JP`, `LOCAL`）及可选地区名。
- 全局与站点级 GeoIP 规则模型 `GeoRuleConfig`：
  ```json
  {
    "enabled": false,
    "mode": "blacklist",
    "countries": ["US", "RU"],
    "action": "block"
  }
  ```
  - `mode`: `"blacklist"`（拦截列表中的国家）| `"whitelist"`（仅放行列表中的国家，例如 `["CN"]` 即一键屏蔽海外流量）
  - `action`: `"block"` | `"challenge"` | `"observe"`
- 接口：
  - `GET /api/v1/rules/geo` / `PUT /api/v1/rules/geo`（全局默认 GeoIP 策略）
  - `GET /api/v1/geo/lookup?ip=1.1.1.1` -> `{ "ip": "1.1.1.1", "country": "AU", "country_name": "澳大利亚" }`

### 9.3 PoW 浏览器无感算力人机验证（升级 `challenge`）
- 站点新增 `bot_challenge` 配置：
  ```json
  {
    "enabled": false,
    "mode": "pow",
    "difficulty": 16,
    "ttl_sec": 1800,
    "always_on": false
  }
  ```
  - `difficulty`: SHA-256 前导零位数（12 ~ 22，默认 16，现代浏览器约 0.3~1.5 秒无感解完）。
  - 控制台只显示一个「全站五秒盾」开关，接口保留 `enabled` 和 `always_on` 兼容已有配置。两者都为 `true` 时开启，控制台切换时同步写入两项。根路径 `/robots.txt` 的 GET 和 HEAD 请求免人机验证。
  - 防护模式下，等候室入场验证、全站五秒盾和规则的 `challenge` 动作独立触发，共用验证方式、难度、通行时长和有效凭证。即使前两项都关闭，CC、地区或自定义规则命中验证动作时仍会要求验证。
  - 数据面验证端点 `POST /__mogate_pow/verify`：接收 `{ "token", "nonce" }`，校验 SHA-256 前导零后下发 HMAC 通行 Cookie `__mogate_pow_pass`。

#### 后台请求人机验证

处于防护模式且可能触发人机验证的站点会在符合条件的顶层 HTML 文档中加载 `GET /__mogate_challenge/browser.js`。无需在业务前端接入 SDK。浏览器中已有的页面需要重新加载一次才能取得脚本。

- 同源 Fetch 和异步 XMLHttpRequest 收到网关在回源前签发的 HTTP 429 及 `X-MoGate-Challenge` 时，在原页面弹出验证框。普通业务 429 不触发。网关保留该响应头并移除上游同名值。
- 脚本仅将票据放在同名请求头中发送给 `POST /__mogate_challenge/prompt`。该接口返回本次计算题或图片验证码，已有通行 Cookie 时返回 204。票据绑定站点、IP 和验证参数，10 分钟有效，不能代替通行 Cookie。核验仍使用 `POST /__mogate_pow/verify` 或 `POST /__mogate_captcha/verify`。
- 同一页面的并发请求共享验证。成功后每个请求最多重发一次，仍经过网关全部检测。取消或等待超过 5 分钟时返回原 429，调用方主动中止或超时的请求不重发。弹窗跟随网页明暗主题，无法判断时使用系统偏好。
- 不自动重放跨域、同步 XHR、无凭据 Fetch、流式上传、直接传入带请求体的 Request 对象和超出重放上限的请求。文本按字符、二进制按字节计量，上限为 1,048,576，表单合计字段名和内容。请求只保存在当前页内存中。
- 脚本需要浏览器允许同源脚本和网络请求。对于只允许 nonce 的页面，网关仅在响应明确禁止缓存且 CSP 将 base-uri 限于本站或禁止时复用该次响应的 nonce，不修改 CSP。禁止改写、流式直出且未做 HTML 动态保护、无法安全解析的页面保留原行为。

#### AI 爬虫防护

在站点的「核心安全 → Vibe-Coded 项目加固」中设置。下例为启用 Vibe 后的推荐策略，使用 `PUT /api/v1/sites/:id` 保存。四项可单独更新，未提交的类别保留当前设置。

```json
{
  "vibe_guard": {
    "enabled": true,
    "ai_bot_policies": {
      "search": "allow",
      "training": "block",
      "user": "allow",
      "other": "challenge"
    },
    "verify_bot_ip": false
  }
}
```

| 字段 | 类别 | User-Agent 示例 |
| --- | --- | --- |
| `search` | 搜索收录 | OAI-SearchBot、Claude-SearchBot、PerplexityBot、Meta-WebIndexer、Amzn-SearchBot、MistralAI-Index、DuckAssistBot |
| `training` | 模型训练 | GPTBot、ClaudeBot、CCBot、MistralAI-Training |
| `user` | 用户主动访问 | ChatGPT-User、Claude-User、Perplexity-User、Google-Agent、MistralAI-User、Amzn-User |
| `other` | 其他已识别的自动采集 | Amazonbot、Diffbot、Scrapy |

`allow` 仅跳过该类爬虫的处置，其他检测照常执行。`challenge` 发起人机验证（429），`block` 直接拦截（403）。同一 User-Agent 命中多类时，优先级为拦截、验证、允许。未识别的客户端不匹配此规则。告警和例外沿用 `vibe-ai-bot`。

根路径 `/robots.txt` 的 GET、HEAD 请求免人机验证，包括全站验证、Vibe、地区、CC、自定义和 CrowdSec 验证。保留直接拦截、身份认证和其他安全检测。墨关不代替源站生成此文件。需要向训练爬虫传达抓取限制时，请确保它可读取源站的规则文件。

可选的 `verify_bot_ip` 对设为允许的搜索收录和用户主动访问执行来源核验。启用前请确认可信代理设置正确。各实例在后台通过 HTTPS 获取 [OpenAI 搜索](https://openai.com/searchbot.json)、[OpenAI 用户访问](https://openai.com/chatgpt-user.json)、[Anthropic](https://claude.com/crawling/bots.json)、[Perplexity 搜索](https://www.perplexity.ai/perplexitybot.json)及[用户访问](https://www.perplexity.ai/perplexity-user.json)、[Mistral 搜索](https://mistral.ai/mistralai-index-ips.json)及[用户访问](https://mistral.ai/mistralai-user-ips.json)、[Amazon 搜索](https://amzndevresources.com/amazonbot/searchbot-ip-addresses.json)及[用户访问](https://amzndevresources.com/amazonbot/amznuser-ip-addresses.json)、[DuckAssistBot](https://duckduckgo.com/duckassistbot.json)和 [Google-Agent](https://developers.google.com/static/crawling/ipranges/user-triggered-agents.json) 地址段，每 6 小时刷新。失败时沿用上次成功结果至多 24 小时。首次加载中、无可用地址段、来源不匹配或不支持核验时改为人机验证。请求处理仅查询本地内存，不向供应商发送访客数据。核验通过不授予站点访问权限。

AI 工具调用 MCP 或 API 时不会打开网页，无法通过人机验证，对它们设为 `challenge` 等同于拒绝访问。这类请求的出口地址与网页抓取不同，核验时一并接受：`Claude-User` 另认 Anthropic [公布的固定出站地址](https://platform.claude.com/docs/en/api/ip-addresses) `160.79.104.0/21` 和 `153.61.208.0/20`（内置于程序，变更时须更新墨关），`ChatGPT-User` 另认 [ChatGPT 连接器地址段](https://openai.com/chatgpt-connectors.json)，供 GPT Actions 使用。这些地址由该厂商的所有用户共用，接口仍须自行鉴权。

Meta-WebIndexer 属于搜索收录。核验时使用 [RIPEstat 的 AS32934 路由](https://stat.ripe.net/data/announced-prefixes/data.json?resource=AS32934)，只采纳查询窗口结束时仍在发布的地址段。该匹配只表明来源网络归属，无法证明单个爬虫身份。Meta-ExternalAgent 仍归训练类，Meta-ExternalFetcher 归用户访问类，按同一网络核验。启用核验时还加载 [GPTBot 地址段](https://openai.com/gptbot.json)，用于统计来源，训练类防护动作不受网段匹配结果影响。

旧配置中的 `ai_bot_policy` 仍可使用，`off`、`challenge`、`block` 分别对应四类统一允许、验证、拦截。仅提交旧字段会重设四类。新旧字段同时提交时，指定的分类值优先。升级后已有站点保留原统一策略，点击「应用爬虫推荐值」并保存可只调整四类处置。旧版节点只能执行旧字段，混合版本集群请先完成节点升级。

#### 陷阱路径

列出站点不存在、只有扫描器才会访问的路径，用于尽早识别扫描来源。在站点的「核心安全 → 陷阱路径」中设置，或用 `PUT /api/v1/sites/:id` 提交。两个字段可单独更新，默认关闭。

```json
{ "traps": { "mode": "observe", "paths": ["/wp-login.php", "/phpmyadmin/"] } }
```

- `mode` 为 `off`、`observe`（只写入攻击日志，后续检测照常执行）或 `block`（返回 403）。建议先用 `observe` 运行几天，确认没有正常访问命中。
- `paths` 最多 100 条，不区分大小写。以 `/` 结尾时包含该目录及其下所有路径，否则只匹配该路径。省略时使用内置清单。根路径、`/robots.txt`、`/favicon.ico`、`/sitemap.xml`、`/.well-known/` 和墨关内部路径不能设为陷阱。内置清单不含 `/admin`、`/login`、`/config.php` 等常见真实路径。WordPress 站点启用前须删除 `/wp-` 开头的各项和 `/xmlrpc.php`。
- 站点处于防护模式且启用智能封禁时，主动命中记 2.5 分，5 分钟内两次触发临时封禁。未启用智能封禁时，按 Vibe Guard 自动熔断的次数累计。两者都未启用则只拦截当次请求。
- 以下请求只拦截、不计分，避免他人在网页或论坛帖子中嵌入陷阱地址，使访客被封：`Sec-Fetch-Site` 存在且不为 `none`；没有该请求头但带有 `Referer`、`Origin` 或图片类 `Accept`；User-Agent 自称搜索引擎或 AI 搜索、用户访问类爬虫。User-Agent 不验证真伪，伪造只能避开计分，仍会被拦截。明文 HTTP 站点的浏览器不发送 `Sec-Fetch-Site`，如果引用页同时隐藏了来源，仍可能被误计分。
- 事件的 `engine` 为 `trap`，`rule_id` 为 `trap-path`，`attack_type` 为 `Trap`（计分）或 `TrapLink`（不计分）。旧版节点忽略此配置，请先升级节点。

#### 行为反爬（仅观察）

在「策略与规则 → 抗压防爬 → 行为反爬」选择一个 HTTP 站点。站点首次使用时关闭此功能。通过 `GET /api/v1/sites` 查看策略，`POST /api/v1/sites` 或 `PUT /api/v1/sites/{id}` 接受以下字段。只提交 `bot_monitor` 可保留其他站点设置。与 CC、Vibe Guard 和站点防护模式独立，已有规则照常运行。

```json
{
  "bot_monitor": {
    "mode": "observe",
    "prefixes": ["/courses/", "/api/questions/"],
    "exclude_paths": ["/api/questions/progress/"],
    "key_type": "ip",
    "key_name": "",
    "resource_param": "",
    "window_sec": 60,
    "requests": 120,
    "resources": 40,
    "sequence": 12,
    "concurrent": 10
  }
}
```

- `mode` 仅接受 `off`（默认）或 `observe`。站点关闭、旁路、维护或四层透传时不观察。仅统计通过既有防护和等候室的 GET 读取，按请求开始计数。跳过常见静态资源、预取标记、Range、Upgrade 和墨关内部路径。不会拦截、修改响应、注入脚本或重放请求。
- `prefixes` 默认为 ["/"]，最多 32 项，每项单独跨路径汇总，按最长前缀匹配。排除前缀 `exclude_paths` 优先，默认空，最多 32 项。路径按字面前缀匹配，以 / 开头，每项最多 256 字节，不含通配符、空格、片段和查询串。示例路径仅说明配置方式。
- `key_type` 支持 `ip`、`cookie` 或 `header`。后两者使用 `key_name` 指定名称（最多 128 个字符），缺失时回退到客户端 IP。共享出口推荐使用稳定的会话 Cookie。账号标识应由可信上游验证、覆盖请求头后再传入，客户端自报的值不能证明身份。
- 默认按 URL 路径区分资源，可选 `resource_param` 指定单个查询参数名（最多 64 字节）。查询串超过 4096 字节时只使用路径。连续遍历判断同一父目录末段数字或同一路径指定参数值的连续递增、递减。
- 以上数值是初始观察阈值。每个访客在每个站点、前缀的首次读取开启固定窗口（5–3600 秒）。读取次数（2–100000）、不同资源数（2–128）、连续编号数（3–100）、并发读取数（2–1000）分别加 30、35、45、25 分。窗口内至少 5 种资源且连续 9 个间隔在 80 毫秒到 5 秒之间、相对首个间隔偏差不超过 10% 时加 20 分。相邻窗口均命中加 15 分。各项每窗只计一次，最高 100 分。分数是观察指标，不代表确认恶意的概率。
- 每个窗口首次命中和等级上升时写入观察摘要。低风险为 1–39 分，中风险 40–69 分，高风险 70–100 分。各节点独立维护内存统计，重启后重新计数。每节点最多 8192 组，分片内优先淘汰近期未使用的组，每组最多记录 128 个不同资源，每秒最多生成 32 条摘要。高负载下可能少记。跨站点、跨前缀或不同会话的记录不会因共用 IP 而合并。
- 在 `GET /api/v1/events?engine=botmonitor&action=observed&site_id={id}` 查看。类型为 `Scraping`，`ml_score` 保存风险分除以 100，`uri` 显示配置前缀加星号，`rule_msg` 给出计数与原因。页面、API、RSC 分类依据请求路径和请求头推断。记录包含来源 IP 和站点信息，不保存原始请求、访客标识值或查询串。观察记录不能直接创建封禁或放行规则。普通站点访问日志仍按原配置处理。

### 9.4 响应敏感信息防泄漏（DLP / Response Shield）
- `GET /api/v1/system/dlp/stats` 汇总本机和有效心跳中的六项 DLP 计数。每个实例取自进程启动以来的最新累计值，重启后从零开始。`reporting_nodes` 与 `total_nodes` 含本机，`state=partial` 表示有节点未计入。
- 站点新增 `dlp` 配置：
  ```json
  {
    "enabled": false,
    "action": "mask",
    "detect_phone": true,
    "detect_id_card": true,
    "detect_bank_card": true,
    "detect_email": false,
    "detect_secrets": true,
    "detect_stack_trace": true
  }
  ```
  - `action`: `"mask"`（响应体自动星号脱敏并打标 `X-MoGate-DLP: masked`）| `"block"`（直接阻断响应返回 403 并记入攻击/泄漏事件）
  - `POST /api/v1/sites/:id/dlp-preview`：Req `{ "sample_text": "...", "dlp": DLPConfig }` -> Res `{ "matched_types": ["phone", "secret"], "masked_text": "...", "hit_count": 2 }`

### 9.5 站点级独立覆写（CRS 覆写 + 站点级 IP 名单 + 多上游负载均衡与健康检查）
- `Site` 对象新增字段：
  ```json
  {
    "upstreams": [
      { "url": "http://127.0.0.1:9443/internal/echo", "weight": 1, "healthy": true, "latency_ms": 1.2, "last_error": "" }
    ],
    "lb_strategy": "round_robin",
    "health_check": {
      "enabled": false,
      "path": "/",
      "interval_sec": 15,
      "timeout_sec": 3
    },
    "crs_override": {
      "enabled": false,
      "paranoia_level": 1,
      "anomaly_threshold": 5,
      "body_limit_kib": 0,
      "non_file_limit_kib": 0,
      "disabled_groups": []
    },
    "geo": { "enabled": false, "mode": "blacklist", "countries": [], "action": "block" },
    "bot_challenge": { "enabled": false, "mode": "pow", "difficulty": 16, "ttl_sec": 1800, "always_on": false },
    "dlp": { "enabled": false, "action": "mask", "detect_phone": true, "detect_id_card": true, "detect_bank_card": true, "detect_email": false, "detect_secrets": true, "detect_stack_trace": true }
  }
  ```
  - 主控和受管节点均需 v1.3.0 或更高版本。`crs_override.enabled=true` 且 Coraza 生效时，`body_limit_kib` 控制单次请求体总量，`non_file_limit_kib` 控制非文件部分。两个字段均为 0–65536 的整数，单位为 KiB。新建时省略或填 0 使用默认值。部分更新（PUT）时省略字段保留原值，显式填 0 恢复默认值，响应可能省略为 0 的字段。总量默认为 1024 KiB，非文件默认为 128 KiB 且不超过总量。显式非文件上限大于有效总量时保存返回 400。
  - JSON 全部计入非文件部分。multipart 仅扣除实际文件内容。超限返回 413，观察模式仍按原策略记录。代理和上传防护的上限分别生效。
  - 当 `crs_override.enabled=true` 且 `body_limit_kib > 1024` 时，纯语义模式也对 `multipart/form-data` 使用上述两项上限。普通 JSON、表单和其他请求体在纯语义模式下仍受 1 MiB 上限约束。
  - 向后兼容：若 `upstreams` 为空则自动使用 `upstream` 单节点；更新 `upstreams` 时同步第一节点到 `upstream`。
  - `lb_strategy` 支持 `round_robin`、`ip_hash`、`least_conn` 和 `sticky`。节点可设置 `backup: true`，优先服务健康主节点。
- `IPRule` 新增可选 `site_id` 字段（`""` 表示全局生效，指定站点 ID 表示仅该站点生效，适合站点级独立白名单/黑名单）。

### 9.6 配置一键导出 / 导入备份 (`/api/v1/system/backup`)
- `GET /api/v1/system/backup/export` -> 返回完整 JSON 快照（包含 `version`, `exported_at`, `sites`, `ip_rules`, `coraza_groups`, `custom_rules`, `cc_rules`, `geo_rule`, `engines`, `settings`；自动脱敏私钥/APIKey 或标明 `redacted` 选项）。
- `POST /api/v1/system/backup/import` -> Req `{ "backup": <BackupBundle>, "mode": "replace"|"merge" }` -> 校验后原子导入并触发全引擎与代理热重载，返回 `{ "imported_sites", "imported_rules", "message" }`。

### 9.7 管理员操作审计日志 (`/api/v1/system/audit`)
- 自动记录所有写操作与登录事件（登录、改密、站点增删改/切模式、规则变更、一键加白/拉黑、引擎配置、系统设置、备份导入）。
- `GET /api/v1/system/audit?page=1&page_size=20&action=&q=&username=&start=&end=`
  - `username` 精确匹配操作人。`start` 和 `end` 是含时区的 RFC 3339 时间，包含边界。
  - Res `data`:
    ```json
    {
      "items": [
        {
          "id": "aud-xxx",
          "timestamp": "2026-12-26T18:40:00Z",
          "username": "admin",
          "client_ip": "127.0.0.1",
          "action": "site.update",
          "target": "默认演示站点",
          "detail": "切换模式为 protect",
          "status": "success"
        }
      ],
      "total": 12,
      "page": 1,
      "page_size": 20
    }
    ```


---

## 10. Sprint 6 新增契约：站点维护模式 + open-appsec Token 傻瓜接入 + 一键安装工具

### 10.1 站点模式扩展 (`Site.mode` 与 `Site.maintenance`)
- `Site.mode` 支持 4 种模式：
  - `"protect"`（拦截模式）
  - `"observe"`（观察模式）
  - `"maintenance"`（维护模式 — 返回优雅 503 维护中页面，支持放行管理员白名单 IP 验证）
  - `"bypass"`（直通模式）
- `Site` 新增 `maintenance` 配置字段（带默认值，向后兼容）：
  ```json
  {
    "maintenance": {
      "title": "站点正在升级维护中",
      "subtitle": "我们正在进行例行系统维护与安全升级，请稍后再试。",
      "estimated_time": "预计 30 分钟内恢复",
      "allow_ips": ["127.0.0.1"]
    }
  }
  ```
- 当 `site.mode == "maintenance"` 时：
  - 若客户端真实 IP 命中 `maintenance.allow_ips`（支持单个 IP 或 CIDR），则正常按防护规则转发至上游（方便管理员提前验证）。
  - 否则立即返回 HTTP `503 Service Unavailable`（带 `Retry-After: 300`、`Cache-Control: no-store`）与内置精美的暗黑护盾风格维护中 HTML 页面。

### 10.2 open-appsec 官方 Token 傻瓜模式（扩展 `OpenAppSecConfig`）
- `GET /api/v1/engines` 中 `openappsec.config` 新增只读状态字段：
  ```json
  {
    "enabled": false,
    "mode": "detect",
    "confidence_threshold": 0.75,
    "agent_url": "",
    "log_ingest_path": "",
    "token_configured": false,
    "model_tier": "basic"
  }
  ```
  - `model_tier`: `"advanced"`（已配置官方 Token）| `"basic"`（未配置 Token，使用开源基础模型）。
- `PUT /api/v1/engines/openappsec` 支持可选传入 `"agent_token": "<token>"`（保存后加密/存储于数据库，GET 时绝不回显明文；传入 `"clear_token": true` 可清空 Token 切回基础模型）。


---

## 11. Sprint 7 新增契约：成熟生产级加固 + 纵深安全 + API 防护 + 基准体检

所有新增字段带安全默认值，兼容既有 SQLite 数据（SQLite 自动迁移至 v5）。

### 11.1 控制台安全加固（TOTP 2FA、登录防爆破、后台 IP 白名单、连接限制、证书临期告警）
- `POST /api/v1/auth/login`：
  - Req 新增可选字段 `"totp_code": "123456"`。
  - 若账号已启用 2FA 且未传 `totp_code`，返回 HTTP 200（`code: 0`）且 `data: { "requires_2fa": true }`（前端平滑切出 6 位验证码输入框，不泄露 JWT）。
  - 连续失败 5 次（5 分钟窗口）自动锁定 15 分钟，返回 HTTP 429 并告知剩余秒数。
- 2FA 管理接口（需登录）：
  - `GET /api/v1/auth/2fa/status` -> `{ "enabled": bool }`
  - `POST /api/v1/auth/2fa/setup` -> `{ "secret": "BASE32...", "otpauth_url": "otpauth://...", "qr_svg": "<svg>...</svg>" }`
  - `POST /api/v1/auth/2fa/enable` -> Req `{ "secret": "...", "code": "123456" }`
  - `POST /api/v1/auth/2fa/disable` -> Req `{ "password": "...", "code": "123456" }`
- `SystemSettings` 新增字段：
  ```json
  {
    "admin_allow_ips": [],
    "max_conns_per_ip": 128,
    "slow_header_timeout_sec": 10,
    "cert_expiry_alert_days": 14,
    "event_aggregate_window_sec": 10
  }
  ```
- `Site` 新增计算字段：`"cert_expiring_soon": false`（当证书剩余 ≤ `cert_expiry_alert_days` 天时为 `true`）。

### 11.2 泛洪攻击日志聚合与 TLS 指纹（JA3 / JA4）
- `AttackSummary` / `AttackEvent` 新增字段：
  - `repeat_count`: `int`（聚合命中次数，默认 1；10 秒内同站点同 IP 同引擎同规则同动作自动折叠递增，陷阱路径另按命中条目和是否计分区分）
  - `ja3_hash`: `string`（HTTPS 请求提取的标准 JA3 MD5 指纹）
  - `ja4`: `string`（HTTPS 请求提取的 JA4 简明指纹）
  - `bot_fingerprint`: `string`（命中的已知自动化客户端特征名，如 `"python-requests"` / `"go-http-client"` / `"curl"`）
- 自定义规则条件 `field` 新增支持 `"ja3"` 与 `"ja4"`。

### 11.3 业务维度限流 + 纯 HTTP 图形验证码（SVG Captcha）
- `CCRule` 新增字段：
  - `key_type`: `"ip"`（默认）| `"header"` | `"cookie"` | `"query"`
  - `key_name`: `string`（当 `key_type != "ip"` 时指定 Header/Cookie/Query 名，如 `"Authorization"` / `"session_id"` / `"user_id"`）
- `BotChallengeConfig.mode` 扩展支持：
  - `"pow"`（SHA-256 浏览器无感算力，HTTPS / localhost 推荐）
  - `"captcha"`（内置纯 Go SVG 算术/字符图形验证码，**纯 HTTP 站点同样完美可用**！）
  - 数据面验证端点 `POST /__mogate_captcha/verify`（校验签名 token + 答案后下发通行 Cookie `__mogate_pow_pass`）。

### 11.4 防误报预设包 + CVE 虚拟补丁热订阅 (`/api/v1/rules/presets` & `/api/v1/rules/patches`)
- **防误报预设包**：
  - `GET /api/v1/rules/presets` -> `{ "items": [{ "id": "wordpress", "name": "WordPress 站点", "description": "...", "enabled": false, "site_id": "", "excluded_rules": ["941100", "942100"], "paths": ["/wp-admin/", "/wp-json/"] }] }`
  - `PUT /api/v1/rules/presets/:id` -> Req `{ "enabled": bool, "site_id": "" }`（热生效！）
  - `discourse` 默认关闭，开启时必须指定单个 HTTP 站点 ID。选择实际处理请求的监听（通常为 HTTPS）。主控和对应节点均需升级至 v1.5.13 或更高版本。
  - 该预设按实际命中内容复核，不按路径排除整条规则。发帖和回复使用 `POST /posts` 的 `raw`，编辑使用 `PUT /posts/:id` 的 `post[raw]`，保存草稿使用 `POST /drafts` 中 `data` 字符串里的 `reply`。支持相应的 `.json` 路径、JSON 和 URL 编码表单。
  - 正文中的三反引号或三波浪线代码块须独立成行并闭合。带查询参数、正文超过 256 KiB、非标准编码、分块上传或字段不明确的请求沿用原检测。标题、代码块外的文字和其他字段照常检查，转发的原文不变。
  - 开启双引擎误报复核后，绑定站点还可复核消息轮询的会话 Cookie 和 `GET /auth/google_oauth2/callback` 的 Google 授权范围。仅处理符合[复核条件](SEMANTIC_EDITORS.md#搜索登录更新检查和请求头)的单次 `930120` 命中。`paths` 用于展示适用范围，`excluded_rules` 仍为空。
- **CVE 虚拟补丁 & 规则热订阅**：
  - `GET /api/v1/rules/patches` -> `{ "items": [{ "id": "cve-2021-44228", "cve": "CVE-2021-44228", "name": "Log4Shell JNDI 注入", "severity": "critical", "enabled": true, "builtin": true, "source_url": "", "seclang": "...", "hits_24h": 0, "updated_at": "..." }] }`
  - `POST /api/v1/rules/patches` -> 创建自定义虚拟补丁或从 URL 订阅拉取规则（`{ "name", "cve", "severity", "seclang"?, "source_url"? }`）
  - `PUT /api/v1/rules/patches/:id` -> 启停或更新虚拟补丁（立即热重载 Coraza！）
  - `POST /api/v1/rules/patches/:id/sync` -> 针对 `source_url` 在线重新拉取热更新规则
  - `DELETE /api/v1/rules/patches/:id` -> 删除非内置虚拟补丁
  - 命中虚拟补丁的事件，`attack_type` 为 `VirtualPatch`，不计入智能封禁。内置敏感文件规则 `710004` 为 `Exposure`，拦截时按敏感文件探测记 0.5 分。旧版两者都记为 `WAF` 且不计分，历史记录不变。告警的攻击类型填 `WAF` 时仍包含这两类。

### 11.5 API 资产自动发现与 OpenAPI Schema 防护 (`/api/v1/api-shield`)
- `GET /api/v1/api-shield/endpoints?site_id=&q=&shadow_only=false`
  - 按当前部署范围读取各实例内存中的资产，节点重启后重新采集。每个实例每站点最多保留 2,000 个方法与路径模板组合。主控按站点、方法和模板合并，累计请求数及拦截数，保留最近的状态码和时间，再按当前 Schema 分类并应用搜索和影子筛选。
  - 首次远程查询可能返回 `pending`，可轮询原请求。`ready` 表示已收到完整报告。`partial` 只包含已知记录，`limited=true` 表示报告因容量或路径限制省略了记录。`reporting_nodes` 和 `total_nodes` 按站点实例计数。无有效样本时省略两个计数，检查 `state` 的 `pending`、`offline`、`missing`、`unsupported`、`stale` 或 `error`。
  - Res `data`:
    ```json
    {
      "items": [
        {
          "site_id": "site-1",
          "site_name": "默认演示站点",
          "method": "GET",
          "path_template": "/api/users/:id",
          "requests": 142,
          "blocked": 3,
          "last_status": 200,
          "in_schema": true,
          "shadow": false,
          "last_seen": "2026-12-26T21:55:00Z"
        }
      ],
      "state": "ready",
      "reporting_nodes": 1,
      "total_nodes": 1,
      "limited": false,
      "total": 1,
      "shadow_count": 0
    }
    ```
- `GET /api/v1/api-shield/schemas/:site_id` / `PUT /api/v1/api-shield/schemas/:site_id`
  - 配置站点级 API Schema 校验：`{ "enabled": bool, "strict_mode": bool, "action": "block"|"observe", "raw_spec": "<OpenAPI 3.0 JSON/YAML>", "routes": [{ "method": "GET", "path": "/api/users/:id" }] }`
  - 支持直接上传 OpenAPI 3.0 JSON（自动解析 `paths` 生成 `routes`）或手动添加允许路由；开启 `strict_mode` 后，未在 Schema 中声明的 API 路径/方法标记为影子 API 并按 `action` 拦截或记录！


---

## 12. Sprint 8 新增契约：建站全能网关 + 可选企业级扩展 + 检测精度优化

所有重型企业扩展（HTTP/3、Redis 集群、多用户 RBAC、WS/gRPC 深度检测）均**默认关闭、零内存开销**，兼容既有 SQLite 数据（SQLite 自动迁移至 v6）。

### 12.1 站点网关全能防护与可选协议扩展（扩展 `Site`）
```json
{
  "force_https": false,
  "https_port": 443,
  "http3_enabled": false,
  "ws_grpc_inspect": false,
  "auth_gate": {
    "enabled": false,
    "username": "guest",
    "password_set": false,
    "ttl_sec": 86400,
    "title": "受保护站点 · 请先验证身份",
    "exclude_paths": ["/health"]
  },
  "hotlink": {
    "enabled": false,
    "allowed_domains": [],
    "allow_empty_referer": true,
    "extensions": [".png", ".jpg", ".jpeg", ".gif", ".webp", ".svg", ".mp4", ".pdf"]
  },
  "security_headers": {
    "enabled": false,
    "hsts": true,
    "x_frame_options": "SAMEORIGIN",
    "x_content_type_nosniff": true,
    "referrer_policy": "strict-origin-when-cross-origin",
    "csp": ""
  },
  "upload_guard": {
    "enabled": false,
    "max_body_mb": 10,
    "blocked_extensions": [".php", ".phtml", ".jsp", ".asp", ".aspx", ".sh", ".exe", ".bat"],
    "allowed_extensions": []
  }
}
```
- `auth_gate` 写请求接受明文 `"password"`（后端 bcrypt 哈希存储，GET 时不回显明文仅返回 `password_set: true`）。
- 数据面内部路由：`POST /__mogate_auth/login`、`POST /__mogate_auth/logout`。

### 12.2 外部 IP 黑名单 URL 订阅 (`/api/v1/rules/feeds`)
- `GET /api/v1/rules/feeds` -> `{ "items": [{ "id", "name", "url", "enabled", "interval_hours", "entry_count", "last_sync", "last_error" }] }`
- `POST /api/v1/rules/feeds` -> `{ "name", "url", "enabled", "interval_hours": 6 }`
- `PUT /api/v1/rules/feeds/:id` / `DELETE /api/v1/rules/feeds/:id`
- `POST /api/v1/rules/feeds/:id/sync` -> 立即拉取更新并返回 `{ "entry_count", "last_sync" }`

### 12.3 Prometheus 监控、定时安全简报与可选 Redis 集群（扩展 `SystemSettings`）
```json
{
  "prometheus_enabled": false,
  "prometheus_token": "",
  "prometheus_token_set": false,
  "digest_enabled": false,
  "digest_schedule": "daily",
  "digest_hour": 9,
  "cluster": {
    "enabled": false,
    "redis_addr": "127.0.0.1:6379",
    "redis_password_set": false,
    "redis_db": 0,
    "node_id": "node-1",
    "sync_interval_sec": 5
  }
}
```
- `GET /metrics`（位于管理端口 `:9443`，仅当 `prometheus_enabled == true` 开放；配置了 `prometheus_token` 时要求 `Authorization: Bearer <token>`）。
- `POST /api/v1/system/settings/test-digest` -> 立即生成并推送一次安全态势简报到已配置的 Webhook。
- `GET /api/v1/system/cluster/status` -> `{ "enabled": bool, "connected": bool, "node_id": "...", "active_nodes": 1, "last_error": "" }`

### 12.4 可选多用户与 RBAC 权限管理 (`/api/v1/system/users`)
- 角色枚举：`"admin"`（超级管理员，全权限）| `"operator"`（运维员：站点/规则/事件/演练读写，不可管理用户/系统设置/备份）| `"auditor"`（只读审计员，可查看常规面板与日志，无权访问用户管理和紧急防护接口）。
- `GET /api/v1/system/users`（仅 `admin`）-> `{ "items": [{ "username", "role", "totp_enabled", "created_at" }] }`
- `POST /api/v1/system/users`（仅 `admin`）-> `{ "username", "password", "role": "operator"|"auditor"|"admin" }`
- `PUT /api/v1/system/users/:username`（仅 `admin`）-> 更新角色或重置密码（禁止降级/删除最后一个 `admin`！）
- `DELETE /api/v1/system/users/:username`（仅 `admin`）

## 13. 紧急防护模式

三个接口均要求 Bearer Token。`admin` 和 `operator` 可以查询、开启和解除防护，`auditor` 访问任一接口均返回 HTTP 403。成功时统一返回 `{ "code": 0, "message": "ok", "data": ... }`，下文展示 `data` 的内容。

### 13.1 查询状态

`GET /api/v1/emergency/status` 返回当前状态。未开启时返回以下默认值。

```json
{
  "active": false,
  "activated_at": "",
  "activated_by": "",
  "site_ids": [],
  "options": {
    "enable_challenge": true,
    "challenge_mode": "pow",
    "tighten_cc": true,
    "cc_max_requests": 20,
    "cc_window_seconds": 10,
    "cn_only": false,
    "enable_waiting_room": false
  }
}
```

开启后，`active` 为 `true`，`activated_at` 为 UTC RFC 3339 时间，`activated_by` 为操作员用户名，`site_ids` 为实际选中的站点 ID。快照和临时规则 ID 仅保存在服务端。

### 13.2 开启紧急防护

`POST /api/v1/emergency/enable` 接受 JSON 对象。选项直接放在请求体顶层，省略的字段采用 13.1 中的默认值。

```json
{
  "site_ids": ["site-1"],
  "enable_challenge": true,
  "challenge_mode": "pow",
  "tighten_cc": true,
  "cc_max_requests": 20,
  "cc_window_seconds": 10,
  "cn_only": false,
  "enable_waiting_room": false
}
```

传入 `{}` 或 `"site_ids": []` 选择开启时所有已启用站点。指定 ID 时仅修改所选站点，保留各站点的启停状态。未知字段、未知或重复 ID、没有可选站点、参数不合法均返回 HTTP 400，整批配置保持原样。已有紧急防护时重复开启返回 HTTP 400，`message` 为 `紧急防护已在运行中，请先恢复常态`。

| 选项 | 开启后的行为 |
| --- | --- |
| 基础防护 | 站点切换到 `protect`，开启站点的 `coraza` 和 `cc` 开关。若全局引擎原本关闭，临时启用范围仅限所选站点，全局配置保持不变。 |
| `enable_challenge` | 打开 `bot_challenge.enabled` 和 `always_on`，模式可选 `pow` 或 `captcha`，保留难度和通行时长。 |
| `tighten_cc` | 每个站点增加一条匹配所有路径的临时 IP 限流规则。按站点、路径和 IP 分别计数。窗口为 1–315360000 秒，阈值为 1–65536 次，超过阈值直接拦截。 |
| `cn_only` | 启用地区白名单并设置 `countries: ["CN"]` 和 `action: "block"`。沿用 GeoIP 对本地网络的豁免。 |
| `enable_waiting_room` | 启用站点等候室，保留原并发上限、排队超时、路径和文案。 |

可选开关为 `false` 时保留该项原有配置。开启成功后返回最新状态，写入 `emergency.enable` 审计记录。若已开启告警且配置了 Webhook，系统会异步通知操作员和站点数量。通知失败不会撤销防护。

### 13.3 恢复常态

`POST /api/v1/emergency/disable` 无需请求体。服务从 SQLite 的 `emergency_state` 逐站恢复 `mode`、`engines`、`bot_challenge`、`waiting_room` 和 `geo`，只按记录的 ID 删除临时 CC 规则，然后清空紧急状态。其他字段在防护期间的修改会保留。成功后写入 `emergency.disable` 审计记录，返回 13.1 的未开启状态。重复解除也返回未开启状态。

每次切换都用一个 SQLite 事务处理站点、规则和快照。代理和检测管线准备成功后才提交并热加载。准备或写入失败时保留切换前的状态，重启后仍可恢复。紧急防护期间请先恢复常态再删除受保护站点或导入配置。

## 智能封禁

管理员在「策略与规则 → 智能封禁」选择站点，或用 `PUT /api/v1/sites/:id` 提交 `{"smart_ban":true}`。默认关闭，已有站点保持原策略。仅用于 HTTP 防护。开启后接管该站点的 Vibe Guard 自动熔断，保留其检测功能和原有配置。停用时恢复旧设置，历史、未到期的记录和手动规则不删除。停用期间暂停执行智能封禁，重新开启时仍在有效期内的记录会继续生效。

### 计分和时长

按站点与规范化后的单个 IP 计分。实际阻断的明确攻击（如 SQL 注入、远程命令执行）记 1 分，扫描和敏感文件探测记 0.5 分，主动访问[陷阱路径](#陷阱路径)记 2.5 分。白名单优先。普通 404、单纯爬虫标识、普通限流、仅观察、本机自检和封禁期间的重复访问不升级。首次 5 分钟滑动窗口累计 5 分仍由原检测规则阻断当次请求，后续请求按临时封禁处理。每次封禁后清空短期计分。多档同时满足时使用最长时长。

对语义引擎和 Coraza 拦截的 `POST`、`PUT`、`PATCH`，若已完整缓存非空正文且不超过 1 MiB，同一站点、同一 IP 在 5 分钟内重复提交相同请求只计一次分。去重依据为方法、主机、目标路径及查询串、Content-Type、引擎、规则、命中证据和逐字节相同的正文。仅在节点内存的短期计分记录中保留摘要，重试不会延长首条记录的有效期。每次请求仍独立检测、拦截和记入访问及攻击统计。重试计入网段请求总数，只有首次计分进入网段计分请求数。无正文的扫描、陷阱路径和无法确认正文完整的命中保持原计分方式。

| 包含本次的触发次数 | 自动封禁 | 人工操作 |
| --- | --- | --- |
| 首次 | 15 分钟 | 可提前解除 |
| 24 小时内 2 次 | 2 小时 | 可提前解除 |
| 24 小时内至少 3 次 | 24 小时 | 可提前解除 |
| 7 天内至少 5 次 | 7 天 | 可提前解除 |
| 30 天内至少 10 次 | 30 天 | 建议管理员复核是否永久封禁 |

按 IPv4 /24、IPv6 /64 分组。近 10 分钟 5 个不同地址触发封禁标为可疑，达到 10 个时只对近 5 分钟有计分的地址限速，每个地址每自然分钟最多 10 次后续请求。达到 20 个、节点至少 20 次计分请求且其占比严格超过 90% 时，建议管理员临时封禁网段 30 分钟。比例按该节点最近 10 个分钟桶（含当前分钟）中进入智能封禁阶段且未被智能封禁或限速的请求计算。近 30 天至少两个 UTC 自然日各有 5 个不同地址触发时列入多日复核。没有自动整段封禁或自动永久封禁。

### 接口与权限

- `GET /api/v1/rules/smart-bans` 返回 `items`、`networks`、`recurring`、`managed`。三种角色可读。每条 IP 记录包含 `site_id`、`ip`、`reason`、`history`（近 30 天最近 10 次触发时间）、`changed`（版本时间）、`until`（0 表示临时规则已解除）。时间均为 Unix 毫秒。`override` 可为 `whitelist`、`blacklist` 或 `permanent`。网段记录含 `site_id`、`prefix`、`node_id`、`addresses`、`requests`、`malicious`、`review`。本机省略节点 ID。
- `POST /api/v1/rules/smart-bans/release` 允许管理员和运维员提交 `{"site_id":"site-1","address":"192.0.2.1","changed":1790000000000}`。使用列表最新版本，返回已解除的临时记录，保留累进历史。
- `POST /api/v1/rules/smart-bans/confirm` 仅管理员可用。将上例追加 `"confirm":"192.0.2.1"` 可确认达到阈值的单 IP 永久封禁。临时记录与站点永久黑名单在同一事务内切换。网段使用 `{"site_id":"site-1","address":"192.0.2.0/24","confirm":"192.0.2.0/24"}`，远端建议另带原 `node_id`。后端复核资格，网段时长固定为 1800 秒。成功返回 `IPRule`，通过 IP 黑名单移除。复核冲突或版本过期返回 409，刷新后重试。
- 写操作沿用操作审计和主控权限限制。启用前先升级主控和相关节点，再核对代理信任范围。Fleet 心跳按站点归属分页同步临时决定与解除记录，每页最多 512 条。主控依据收到的触发事件独立计算时长，不接受节点发起的永久规则。节点断线时继续使用本地策略，恢复后逐页收敛。短期分数和流量分母在各节点内存中独立计算。此协议不通过独立 Redis 集群传输。
- 本地 SQLite 启动时自动创建 `smart_bans` 及索引。启动和决定写入时清理超过 30 天的旧记录。单进程的短期计分、网段和封禁历史各最多 16,384 项。达到容量后保留已有记录，不再为新来源分配相应状态，原检测规则仍然工作。配置备份含开关及已确认的 IP 规则，不含运行时计分和处罚历史。

## 14. Fleet 节点接入命令

### 14.1 双向控制通道（v1.6.0 起）

主控在 HTTPS 和 WSS 心跳响应的 `crowdsec` 中返回 `status`、`last_sync`、名单条目数 `count` 和版本 `version`。版本发生变化时，节点使用相同的节点凭据请求 `GET /api/v1/fleet/crowdsec`，响应数据为 `{ "version": "...", "items": [...] }`，条目与主控决策格式相同，保留原始 `created_at` 和 `duration`。整份名单最多 150000 条，响应上限 64 MiB。仅当版本一致且整份校验通过才替换。空数组和 `disabled` 会清空，下载失败或主控首次拉取失败保留未过期缓存。策略快照的 `crowdsec` 为禁用的空配置，不含主控 LAPI 地址、密钥或日志路径。攻击事件沿用 `POST /api/v1/fleet/events`，无需额外上传日志文件。

节点先向 `POST /api/v1/fleet/heartbeat` 发起 HTTPS 心跳。主控返回 `wss_capable: true` 时，节点使用同一主控地址、证书验证策略和节点凭据发起 `GET /api/v1/fleet/stream` WebSocket 升级。请求头使用 `X-MoGate-Node-ID` 和 `Authorization: Bearer <节点令牌>`，禁止浏览器 Origin 和查询参数。每个节点最多一条有效连接，替换连接、移除节点或关闭主控时会断开原连接。

`GET /api/v1/fleet/nodes` 中，在线节点的 `transport` 为 `wss` 或 `heartbeat`。离线时省略。节点通过 WSS 交换常规心跳，HTTPS 请求仍用于拉取策略快照、回传运行报告与日志、批量上传事件和按分钟聚合的流量。

| 方向 | JSON 文本帧 type | 行为 |
|---|---|---|
| 节点 → 主控 | `heartbeat` | `heartbeat` 对象沿用 HTTPS 心跳请求，最大 1 MiB，同一时间仅一份等待回复 |
| 主控 → 节点 | `reply` | `reply` 对象沿用心跳响应，包含策略版本、运行查询与清空任务，响应帧最大 64 MiB |
| 主控 → 节点 | `wake` | 要求尽快交换一次心跳。短时间内多次通知合并，节点按策略版本及站点归属处理任务 |
| 主控 → 节点 | `watch` | `watch_seconds` 为 15 秒。查看等候室时每个节点最多每 5 秒续订一次 |
| 节点 → 主控 | `rooms` | 含 `revision` 和 `rooms.sites`。订阅期间约每秒一次，占用变化合并至最快每 250 毫秒一次。只更新人数缓存，不更新节点在线时间，也不能作为清空回执 |

WSS 心跳在 3 秒内未完成或连接失败时，节点回到 HTTPS 心跳，并以带抖动的指数退避重连，最长间隔约 60 秒。主控 45 秒未收到完整心跳会断开连接。降级沿用现有任务 ID、版本约束和回执校验，清空操作未收到确认时仍需核对结果，禁止自动重复清空。

### 14.2 接入设置

管理员在主控调用 `GET /api/v1/fleet/tokens`，响应的 `data.items` 为令牌记录，`data.join_defaults` 为主控保存的接入设置，包含 `hub_url`、`tls_mode` 及仅自定义模式使用的 `custom_pin`。首次读取时 `hub_url` 为空，控制台按浏览器当前域名和端口填入 HTTPS 地址。主控有管理端证书时初始模式为 `hub_pin`，否则为 `https`。列表不返回令牌明文或完整命令。

`POST /api/v1/fleet/tokens` 生成单次接入命令。例如通过受信任的 HTTPS 反向代理接入时可提交以下请求体。

```json
{
  "hub_url": "https://edge.example.com:8443",
  "tls_mode": "https",
  "name_hint": "edge-01",
  "group": "east",
  "ttl_minutes": 15
}
```

- `hub_url` 和 `tls_mode` 应同时提供。地址必须使用 HTTPS，仅允许主机和可选端口，末尾的单个斜杠会被移除。不接受用户信息、子路径、查询参数或片段。
- `hub_pin` 使用主控当前管理端叶证书的 SHA-256 指纹。若主控没有证书，返回 400。
- `https` 使用节点系统信任库验证证书链和主机名，命令不含 `--pin`。
- `custom_pin` 必须增加 `custom_pin` 字段，填写 64 位十六进制 SHA-256 指纹或以冒号分隔的 32 个字节。主控将其转为小写并移除冒号。其他模式不得传入非空指纹。
- `name_hint` 和 `group` 可选，`ttl_minutes` 为 1–1440 的整数，省略或传 0 使用 15 分钟。

成功时 `data` 包含 `id`、`token`、`expires_at`、`command`、`hub_url`、`tls_mode` 和 `hub_cert_pin`。最后一项为本次命令实际使用的指纹，标准 HTTPS 模式为空字符串。令牌明文和命令只在创建时返回。请勿记录响应正文。

显式提交的接入设置与令牌在同一事务中保存，供所有主控管理员下次生成命令使用。已接入的节点不受影响。旧客户端省略全部接入设置时继续按请求 Host 和主控当前证书生成命令，不读取或覆盖已保存的默认值。

### 宝塔站点兼容与精确规则例外

站点 web 增加可选布尔字段 `baota_compat` 和 `redirect_497`，默认关闭。字段行为见 WEB_GATEWAY.md。
`web.baota_redirect_first` 自 v1.5.11 起可选，默认关闭。要求开启宝塔兼容、监听 HTTP 80 并配置无条件的 `^~ /` 同域 301。主控与目标节点都需升级。此设置不修改自定义规则及其例外范围。
全局自定义规则可传 `excluded_bindings`，每项包括 `site_id` 和 `domain`。仅在选中的站点 ID、显式绑定及请求域名都相符时跳过本条规则。请求携带端口时必须与该站监听端口一致。禁止通配符，最多 256 项，空数组清除。仅向持有对应站点的受管节点下发相关例外，旧节点需先升级。SecLang 仅预览条件，绑定范围由网关执行。

### 宝塔站点双入口（v1.5.14）

- `web.panel_http` 可选。仅供启用 `baota_compat` 的 HTTPS 443 站点使用。非空 `addresses` 单独指定 HTTP 80 监听地址。与 `force_https`、`redirect_port` 和访客双向认证互斥。`redirect_root=true` 保留宝塔优先 301 与验证目录、OAuth 发现路径，否则共享业务路由。删除此字段会移除附加的 80 监听。
- `web.panel_guard` 默认关闭，按导入模板的正则优先级启用站点级敏感文件防护。`web.default_proxy` 是默认上游的专用 HTTPPolicy，启用后按宝塔优先前缀根代理处理，仅在存在默认上游时有效。
- 主控和节点均需支持此版本。按 [合并说明](WEB_GATEWAY.md) 预览并执行，旧版节点无法解释附加入口。
