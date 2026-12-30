# 墨关 MoGate

[![空闲 RSS 34~63 MiB](https://img.shields.io/badge/空闲_RSS-34~63_MiB-096b61)](docs/BENCHMARK_REPORT.md)
[![吞吐 5,403~12,091 QPS](https://img.shields.io/badge/吞吐-5%2C403~12%2C091_QPS-16649a)](docs/BENCHMARK_REPORT.md)
[![GoTestWAF 99.32](https://img.shields.io/badge/GoTestWAF-99.32%2F100-7653a5)](docs/BENCHMARK_REPORT.md)
[![waf-bypass 95.1%](https://img.shields.io/badge/waf--bypass-95.1%25-0d9488)](docs/BENCHMARK_REPORT.md)

墨关是一款单二进制 Web 应用防火墙（WAF）。它把反向代理、Coraza + OWASP CRS、自研纯 Go 编译器级 AST 语义引擎 v2.0、Vibe Guard 加固、限流、人机验证和管理 API 集成到一个 Go 进程，适合资源有限的服务器。

遇到突发流量时，管理员和运维员可以通过[紧急防护 API](docs/API_SPEC.md#13-紧急防护模式)一次加固多个站点。解除防护时，墨关从 SQLite 快照恢复原配置并移除临时 CC 规则，进程重启后也能恢复。

徽章取自[单机实测报告](docs/BENCHMARK_REPORT.md)与第三方盲测（`GOMAXPROCS=2` 模拟 2C4G）：
- **双引擎协同模式（默认）**：空载 RSS ~63 MiB（峰值 ~88 MiB），混合流量 ~5,400 QPS，GoTestWAF **99.32 分**（攻击 97.31%，正常文本 141/141 零误报，API 100%），Nemesida `waf-bypass` **95.1%**（非 Base64 **96.7%**）。
- **极速纯语义模式（关闭 Coraza，仅运行自研 AST 语义引擎 v3.0）**：空载 RSS **34.7 MiB**（峰值 47.4 MiB），混合流量 **12,091 QPS**（P50 1.21 ms），GoTestWAF **98.91 分**（攻击 95.70%，正常文本 141/141 零误报，API 100%），Nemesida `waf-bypass` **84.4%** 且误报组 **19/19 零误报**。实际表现随硬件、请求和规则变化。

## 核心能力

- **单二进制部署**。纯 Go 构建，内置离线 GeoIP、SQLite WAL 和可嵌入的控制台。
- **核心攻击防护与多引擎协同**：
  - **墨关自研 AST 语义引擎 v3.0**：纯 Go 零 CGO 编译器级解析（多方言递归下降 SQL AST + WHATWG HTML5/JS 状态机与执行汇 + POSIX/PowerShell 管线 AST + 多编码载体重组 + 独立轻量级 HTTP 协议合规层），支持**独立纯语义极速模式**（关闭 Coraza，34.7 MiB 内存 / 12,091 QPS / GoTestWAF 98.91 分），也支持与 Coraza 双引擎协同补漏与保守误报复核。
  - **[SQL 与模板编辑](docs/SEMANTIC_EDITORS.md)**　保护模式下，未配置可信字段时也会复核受限的报表查询和展示模板。管理员可按站点、方法、路径和字段收窄范围。默认双引擎会核对 Coraza 的实际命中，保留独立风险证据。参见[第八轮对照与局限](docs/SEMANTIC_HOLDOUT_8_2026-12.md)。
  - **Coraza WAF v3.9.0 + OWASP CRS v4.25.0**：10 大分类热开关、Paranoia Level 1–4、支持**按站点独立覆写 CRS 敏感度与分类**（共享编译缓存省内存）。
  - **可视化自定义规则**：无代码构造 AND/OR 条件规则并实时预览生成的 SecLang。
  - **CrowdSec Bouncer + JSONL 闭环**：流式拉取 LAPI 封禁决策，高危拦截写 JSONL 供 CrowdSec 自动拉黑回推。
  - **open-appsec 可选接入**：Webhook 告警接收与本地日志尾读，不启用零内存占用。
- **站点防护（支持每站点独立启停与配置）**：
  - **离线 GeoIP & 地区封禁**：内置 248 个国家/地区离线库，一键屏蔽海外流量（仅允许中国大陆访问）+ 实时 IP 归属地查询。
  - **SHA-256 PoW 浏览器无感算力验证**：12–22 bit 难度可调，支持全站五秒盾模式或 CC/规则联动触发。
  - **等候室限流（Waiting Room）**：按站点限制有效通行会话数，超限自动排队，分别显示前台在线、有效通行与正在排队。
  - **[行为反爬观察](docs/API_SPEC.md#行为反爬仅观察)**：每个 HTTP 站点独立设置路径范围和阈值，记录高频读取、资源遍历及异常并发。默认关闭，启用后仅观察，不参与拦截。
  - **页面动态加密（Dynamic Protection）**：每次请求随机密钥加密 HTML/JS 响应体，防静态爬虫抓取源码。
  - **智能封禁**。在「策略与规则 → 智能封禁」选择 HTTP 站点并启用。按站点和来源 IP 分级临时封禁，保留近 30 天的处罚记录。永久封禁和网段封禁建议均需管理员确认。启用前请核对可信代理和真实客户端 IP，避免将共享出口当成单一访客。详见[计分、复核和接口变更](docs/API_SPEC.md#智能封禁)。
  - **[AI 爬虫与引流](docs/API_SPEC.md#ai-爬虫与引流)** 在「监控」下按站点和平台查看爬虫请求、网段匹配、成功响应、防护处置和浏览器引流落地。仅带 UTM 标记的访问单列。主控汇总受管节点数据，无需开启访问日志。
  - **陷阱路径**。列出站点不存在、只有扫描器才会访问的路径，命中后拦截并计入智能封禁。在站点的「核心安全」中设置，默认关闭，建议先用「仅记录」核对。详见[匹配和计分规则](docs/API_SPEC.md#陷阱路径)。
  - **Vibe Guard（AI 编程项目一键加固）**：一键封禁遗忘的调试/文档端点（`/swagger`、`/openapi.json`、`/debug/pprof`、`/metrics`）、封禁 SourceMap 与开发残留（`*.js.map`、`/.cursor/`、`docker-compose.yml`）、拦截 GraphQL Introspection、按搜索收录、模型训练、用户主动访问、其他自动采集分别设置[AI 爬虫防护](docs/API_SPEC.md#ai-爬虫防护)，可选核验官方 IP，读取 `/robots.txt` 免人机验证、以及反 AI Agent 高频试探自动熔断与生产隐匿规则响应头。
  - **响应防敏感信息泄漏（DLP）**：支持手机号、身份证、Luhn 银行卡、邮箱、OpenAI / Anthropic / Gemini / Supabase / Stripe / GitHub / AWS 密钥与报错堆栈自动脱敏或阻断；支持**仅检测 4xx/5xx 异常响应**与**路径排除**，完美兼容 `new-api` 等正常下发令牌的站点。
- **反向代理与运维**：
  - **多节点管理（Fleet）**。在主控点击「接入新节点」，复制一次性命令到目标主机执行，即可自动安装并接入。主控统一下发站点策略，节点间共享全局动态黑名单。
  - **多上游负载均衡与主动健康检查**。支持权重、IP Hash、最少连接、会话保持、备用节点和有限重试。
  - **网站与网关策略**。按精确路径、前缀、正则和条件分流，配置静态目录、反向代理、URL 重写、CORS、外部认证、错误页、访问日志、压缩、缓存和双向 TLS。
  - **应用与四层转发**。对接 PHP-FPM、uWSGI、SCGI，单独建立 TCP、UDP 或按 TLS SNI 分流的转发规则。四层流量不经过 HTTP 防护。
  - **ACME / Let's Encrypt 自动申请与续期 HTTPS 证书**（带系统级「是否开放自动申请」总开关）。
  - **CDN / 反向代理真实客户端 IP 安全提取**（可信代理 CIDR 防 Header 伪造）。
  - **实时 Webhook 攻击告警**（飞书 / 钉钉 / Telegram / 通用，防风暴限频）、**配置一键 JSON 导入/导出备份**、**管理员操作审计日志**。

## 快速开始

### 一行在线安装（GitHub Releases）

支持 Linux amd64 / arm64，需要 Bash、systemd 或 OpenRC、curl、tar，以及 `sha256sum` 或 `shasum`。首次安装默认使用管理端口 9443，并在 8080 创建演示站点。若 8080 已有业务或无需演示站点，安装时加 `--no-demo-site` 即可跳过。该参数不会删除已有站点。建议通过防火墙限制管理端口的访问来源。

可直接执行以下一行命令在线安装：

```bash
curl -fsSL https://raw.githubusercontent.com/Hanserprpr/MoGate/main/deploy/install.sh | sudo bash
```

脚本优先读取终端交互输入。无人值守新安装默认仅在本机 `http://127.0.0.1:9443` 提供管理服务。加 `--admin-tls` 可在本机启用自签 HTTPS。如需指定版本或无人值守参数，可执行：

```bash
repo=Hanserprpr/MoGate
curl -fsSL "https://raw.githubusercontent.com/$repo/main/deploy/install.sh" | sudo bash -s -- --repo "$repo" --version v1.0.0 --admin-tls --admin-addr 127.0.0.1:9443 --non-interactive
```

省略 `--version` 时下载最新正式版。以下示例需要先安装 Cosign；默认使用 `https://gh-proxy.com/`（备用 `https://ghproxy.net/` 或自建镜像），仅加速发布包和校验文件，安装脚本仍从 GitHub 获取。

```bash
repo=Hanserprpr/MoGate
curl -fsSL "https://raw.githubusercontent.com/$repo/main/deploy/install.sh" | sudo env MOGATE_REPO="$repo" MOGATE_VERSION=latest MOGATE_MIRROR=https://gh-proxy.com/ bash -s -- --admin-tls --verify-signature
```

在线安装先核对当前架构的发布包与 `SHA256SUMS`，校验通过后才解压。加 `--verify-only` 可在临时目录验证发布包，无需 root，也不会安装服务。仅运行你信任的安装脚本。

- 已安装 Cosign 时，脚本默认验证 `SHA256SUMS.sigstore.json` 和指定仓库的 GitHub Actions 发布身份。即使指定了哈希，签名缺失或无效也会终止安装。`--verify-signature` 强制要求 Cosign 和有效签名，优先级最高。
- 未安装 Cosign 时，直接从 GitHub 下载会提示风险并校验 SHA-256。使用 `MOGATE_MIRROR` 或第三方 `--release-url` 时，须用 `--sha256 <64-hex>` 指定从独立可信渠道取得的发布包哈希。镜像本身提供的清单无法防止镜像同时替换发布包和清单。
- 仅在明确接受上述风险时使用 `--allow-unsigned` 或 `MOGATE_ALLOW_UNSIGNED=true`。验签不可用或失败时，脚本仍会检查 SHA-256 和已指定的哈希。

### 离线安装

从同一个 Release 下载对应架构的压缩包和 `SHA256SUMS`，放入空目录。以 amd64 为例，arm64 主机请替换文件名中的架构。

```bash
sha256sum -c --ignore-missing SHA256SUMS && tar -xzf mogate-linux-amd64.tar.gz && sudo ./install.sh --admin-tls
```

也可以把独立的 `install.sh`、发布包和校验清单放在同一目录，执行 `sudo bash install.sh`。已安装 Cosign 时，还需放入同一版本的 `SHA256SUMS.sigstore.json` 并用 `--repo OWNER/REPO` 指定发布仓库。解压后的安装包可完全离线使用。安装完成后运行 `sudo mogate-ctl` 打开中文管理菜单。

### 接入新节点

从 v1.3.1 起，主控生成的接入命令支持自动安装。要指定反向代理地址和证书验证方式，请将主控升级至 v1.5.9 或更高版本后重新生成命令。

在主控「节点管理 → 接入新节点」中核对接入地址。首次默认使用当前控制台的域名和端口，可改为目标主机能访问的 HTTPS 地址，例如 `https://hub.example.com:9443`。只填写域名或 IP 和可选端口，代理需将 `/api/v1/fleet/` 下的请求转发到主控。

| 证书验证方式 | 适用场景 |
| --- | --- |
| 固定主控证书指纹 | 直连启用了 HTTPS 的主控时默认选用，适用于主控自签名证书。 |
| 标准 HTTPS 验证 | 由可信的反向代理或 CDN 提供 HTTPS，节点信任签发机构且证书匹配接入域名。证书正常续期后无需重新接入。主控自身未启用 HTTPS 时默认选用。 |
| 自定义证书指纹 | 代理使用独立的自签名证书。从可信渠道核对代理对外提供的叶证书 SHA-256 指纹，可粘贴 64 位十六进制或以冒号分隔的 32 个字节。 |

生成命令后，主控会为所有管理员记住接入地址和验证设置，不改变已有节点。固定指纹的节点在证书更换后需要更新指纹。如果遇到 `fleet Hub certificate pin mismatch`，先核实节点实际访问的地址及证书。若 HTTPS 由可信代理终止且证书受节点信任，选择「标准 HTTPS 验证」重新生成命令。验证失败不会自动切换模式。

以 root 或有 sudo 权限的用户在目标 Linux 主机执行生成的命令。每条命令仅可接入一台主机，默认 15 分钟内有效。命令包含一次性令牌，请勿分享或粘贴到公开日志。

若缺少 `/usr/local/bin/mogate-ctl`，命令会从 GitHub 下载主控版本对应的安装脚本和发布包，按上述在线安装要求完成无人值守安装。安装失败会停止接入。自 v1.5.8 起，主控生成的接入命令自动跳过演示站点，无需为演示预留 8080。请确认管理端口 9443 和主控分配给该节点的实际监听端口可用。已有该工具的主机会跳过安装和升级，可离线安装后再执行接入命令。接入成功后墨关服务会重启，可用 `sudo mogate-ctl fleet status` 查看本机接入信息，并在主控确认节点在线和策略同步状态。

### 如何看请求耗时和攻击 IP（v1.6.1 起）

- 先看普通请求的完整耗时与 P95，再对照 WAF 检查和回源到响应头的耗时。长轮询、SSE 和 WebSocket 单独展示。只有已结束的请求进入统计，分项仅覆盖升级后采集的样本，原有总体平均保留长连接。
- 499 表示下游在响应前断开，可能来自浏览器或前置 CDN。504 表示网关超时或上游返回 504。已发送响应头的连接中断保留原状态。历史访问日志保持原样。
- 回环地址不计入攻击 IP 排行和独立攻击 IP 数，仍可在事件中查看。控制台自检使用一次性标记，单凭相同路径或请求头无法将公网请求标为自检。

### Fleet 双向长连接（v1.6.0 起）

先升级主控，再升级节点。已有节点沿用原凭据和证书验证方式，无需重新接入、对外开放节点管理端口或连接远程数据库。可在「节点管理」查看每台节点的连接方式。

- **WSS 长连接**。节点主动连接主控。配置变更、运行详情与日志查询、清空等候室都会立即通知相关节点。等候室页面可见时每秒批量刷新，人数变化会触发节点加快上报。离开页面后自动恢复常规频率。
- **HTTPS 心跳**。旧版节点、长连接中断或代理未放行 WebSocket 时继续按原有心跳工作，默认周期约 10 秒。新版节点会自动重试长连接。若主控暂时完全不可达，节点继续执行本地已生效的策略。

若主控前有反向代理，请在原有 Fleet 转发规则中允许 `GET /api/v1/fleet/stream` 进行 HTTP/1.1 WebSocket 升级，保留 `Upgrade`、`Connection`、`Authorization` 和 `X-MoGate-Node-ID` 请求头。建议空闲超时至少 60 秒。其他 Fleet 接口继续使用原有 HTTPS 转发。升级后若仍显示「HTTPS 心跳」，先检查主控和节点版本，再检查该路径是否返回 HTTP 101。

### 管理与升级

运行 `sudo mogate-ctl upgrade` 更新到最新版本。可加 `--mirror https://gh-proxy.com/` 通过镜像下载发布包，或加 `--version v1.0.1` 指定版本。

**等候室人数**　首次放行和排队获准后，临时占用一个名额 15 秒。可见页面立即发送心跳，首次成功后转为前台在线，之后每 15 秒续期。最后一次心跳满 45 秒释放名额。若配置的通行有效期更短，以较短者为准。刷新、API 请求和排队轮询均不能续期。有效通行数包括临时与在线会话，同一通行证只计一次。返回前台时，失效的通行证需要重新申请并按顺序排队。

**入场验证**　在「策略与规则 → 等候室限流 → 编辑配置」中单独设置「入场人机验证」。新站点默认关闭，旧站点保留原有入场验证状态。防护模式下开启后，受保护路径和恢复申请需要有效的站点 PoW 或图形验证凭证。关闭后，全站五秒盾和配置了人机验证的规则仍可要求验证。验证前不占位、不排队。明确的静态资源以及读取 /robots.txt 不占用等候室名额。无脚本的客户端无法持续占位，纯 API 客户端可能无法完成验证。请按业务范围设置路径。验证和心跳能减少自动化流量占位，无法保证每个会话都来自真人。

**等候室放行（v1.6.8 起）**　每个节点按空位数给队列前面的访客预留名额。例如有 3 个空位时，前 3 位均可在下次轮询时进入，无需等第 1 位先刷新。如果空位多于排队票据，新访客可以直接使用剩余名额。有空位但排队顺序仍会阻挡请求时，节点会回收连续 20 秒没有轮询或重新访问的排队票据。页面恢复后可重新排队。原有排队超时仍是票据的有效期上限。

**远程等候室（v1.5.16 起）**　先升级主控，再升级承载站点的节点。重启节点会重置该节点内存中的通行资格和队列，建议避开排队高峰。未查看页面时节点默认约每 10 秒上报一次，主控会标出未上报、版本过旧或离线的节点。部署到全部节点的站点仍按每台机器独立限流，后台汇总已上报的通行人数、排队人数和容量。清空会收回通行资格，覆盖该站点的所有部署节点。回执不完整时请先核对各节点状态，避免再次清空新进入的访客。

`sudo mogate-ctl import-nginx` 自动扫描原生 Nginx、宝塔和 1Panel 的常见配置路径，单机和主控本机在确认后保存并重载。受管节点会将站点提交给已接入的主控。也可在控制台「站点管理 → 从 Nginx 导入」粘贴配置。

```bash
sudo mogate-ctl import-nginx --dry-run
sudo mogate-ctl import-nginx --drafts --dry-run
sudo mogate-ctl import-nginx --path '/etc/nginx/conf.d/*.conf' --certs
```

`--dry-run` 仅预览。`--path` 支持文件、目录或通配符，多个路径用逗号分隔。`--certs` 会以 root 读取配置引用的证书和私钥并在导入时保存到数据库，仅对可信配置使用。默认导入为禁用状态，网站使用观察模式，四层转发使用透传模式。建议先在空闲端口验证，确认后再切换原端口。

管理菜单第 10 项会同时预览可导入站点和待核对草稿。命令行加 `--drafts` 可获得相同行为，不能和 `--enable` 同用。确认后，草稿保持禁用。管理员可在「编辑站点」核对未转换的指令，解除草稿限制。冲突和不支持的站点仍会跳过。

**受管节点导入（v1.5.0 起）**　先升级主控，再升级执行导入的节点。用 `sudo mogate-ctl fleet status` 确认接入信息，在节点执行 `sudo mogate-ctl import-nginx --certs --dry-run` 核对首行的节点 ID、主控 HTTPS 地址及监听范围。去掉 `--dry-run` 并确认后，站点和读取成功的证书、私钥会保存到主控。请仅向可信主控提交。主控「站点管理」中按该节点核对禁用站点，再安排启用。受管导入不支持 `--enable`，主控不可用时停止导入，不改写本机副本。旧版仅写在节点本地的站点不会自动上传。

从 v1.4.0 起，导入时可保留指定监听 IP 和站点级可信代理。正式与演练环境共用域名和端口时，务必保留各自的地址。使用新字段前，请先将主控和所有目标节点升级至 v1.4.0 或更高版本，避免旧节点忽略绑定范围或转发策略。

### 托管前端并转发 API

管理员在「站点管理 → 添加站点」选择「静态网站」或「静态 + API」。假设构建产物已放在 `/srv/app/dist`，后端监听 `127.0.0.1:9000`，选择后者并填写下表即可。

| 设置 | 示例 | 效果 |
| --- | --- | --- |
| 静态目录 | `/srv/app/dist` | 访问 `/` 返回 `index.html` |
| 单页应用回退 | 开启 | 刷新 `/orders/42` 时返回首页，缺失的 `.js`、`.css` 仍返回 404 |
| API 路径前缀 | `/api/` | 只将该前缀下的请求送到 API 上游 |
| 上游地址 | `http://127.0.0.1:9000` | 后端收到完整的 `/api/orders?id=42` |

若后端只接收 `/orders`，在完整配置的「路径分流」中打开「用上游路径替换匹配部分」，将上游设为 `http://127.0.0.1:9000/`。还可单独添加 `/uploads/` 的目录别名或 `/ws/` 的代理。精确匹配优先。最长前缀带有优先标志时直接使用，否则按顺序尝试正则，最后回到该前缀。未匹配时使用默认上游，没有默认上游则返回 404。详见[站点路由接口](docs/API_SPEC.md#31-路径分流与静态托管)。

只将公开构建产物放入托管目录。服务账号需要目录遍历和文件读取权限。systemd 安装默认隔离用户家目录，容器部署可将构建目录以只读方式挂入容器。多节点部署需分别准备文件，配置同步与备份只包含路径。静态目录不可与墨关数据目录重叠。目录无法读取时请求返回 404。

### 迁移 Nginx 和配置网关

以下网关功能从 v1.2.0 开始提供。集群部署时，请先将主控和受管节点全部升级至 v1.2.0 或更高版本，再启用新配置。

- 在「站点管理 → 从 Nginx 导入」查看每条指令的文件、行号和转换结果。常用的正则与命名路径、多个首页、`try_files`、`rewrite`、上游组、应用网关和部分 `stream` 配置可以一起预览。应逐项检查跳转目标、尾斜杠、认证条件和标记为需要手动处理的指令。
- 网站编辑器的「基础与路由」设置各条路径的目标和覆盖项。「网关策略」设置全站默认值。「证书与模式」管理 HTTPS 和双向 TLS。「监控 → 访问日志」支持跨站点和节点筛选与翻页。站点卡片的「运行详情」支持查看本机及[远程节点的监听、回源、缓存和访问日志](docs/WEB_GATEWAY.md#远程运行详情)。
- 在「站点管理 → 四层转发」配置 TCP、UDP 或 TLS 透传。若只对内网开放服务，请先设置来源白名单。

从 v1.3.0 起，可以在「核心安全 → 站点独立 OWASP CRS」分别配置请求体总上限和非文件上限。迁移大 JSON 接口时，请同时核对代理上限。使用此功能前请将主控和受管节点升级至 v1.3.0 或更高版本。详见[对齐请求体上限](docs/WEB_GATEWAY.md#对齐请求体上限)。

[网关配置与迁移指南](docs/WEB_GATEWAY.md)包含可提交的禁用站点示例、配置继承规则、兼容范围和本地验证方法。

### 从旧版本升级

先停掉旧服务并备份整个数据目录，包括 SQLite 的 WAL 文件、证书和密钥。安装脚本使用 `mogate` 用户、`/opt/mogate` 安装目录和 `/var/lib/mogate` 数据目录。若旧目录不同，请先将完整数据复制到新目录，并确保服务用户可读写，或直接用 `-data-dir` 指定原目录。

首次打开时，若目录内只有旧库 `aegis.db`，墨关会先合并已提交的 WAL 数据，再将数据库改名为 `mogate.db` 并升级到 SQLite 架构 v9。两个库同时存在时优先使用 `mogate.db`，保留旧文件。升级后请重新登录，更新 `MOGATE_*` 环境变量、`mogate_*` 监控指标和 CrowdSec 采集路径。已有 TOTP 密钥继续有效。

### 管理控制台 HTTPS

控制台默认仅监听本机 `127.0.0.1:9443`，可通过 `http://127.0.0.1:9443` 访问。监听所有网卡（`:9443`）或局域网 IP 时必须启用 HTTPS。安装脚本会为远程监听自动启用自签 HTTPS，已有自定义证书时沿用原配置。直接启动二进制时可选以下一种方式，并通过防火墙限制管理端口的访问来源。

```bash
./bin/mogate -data-dir ./data -admin-addr :9443 -admin-tls-self-signed
# 或使用自有证书链和私钥
./bin/mogate -data-dir ./data -admin-addr :9443 -admin-tls-cert /path/fullchain.pem -admin-tls-key /path/key.pem
```

- HTTPS 最低支持 TLS 1.2。自签证书采用 ECDSA P-256，有效期一年，包含 localhost、回环 IP、检测到的本机 IP 和指定的管理主机。重启时复用有效证书，过期或缺少当前地址时重新生成。证书和私钥位于 `<data-dir>/admin-tls/{cert,key}.pem`，私钥权限为 `0600`。
- 一键安装的数据目录为 `/var/lib/mogate`。自签证书初次访问会出现浏览器信任提示，可在服务器执行 `sudo openssl x509 -in /var/lib/mogate/admin-tls/cert.pem -noout -fingerprint -sha256` 核对指纹。对外服务建议使用受信任的证书。
- 环境变量为 `MOGATE_ADMIN_TLS_SELF_SIGNED=true`，或成对配置 `MOGATE_ADMIN_TLS_CERT` 与 `MOGATE_ADMIN_TLS_KEY`。命令行优先，同一时间只能启用一种方式。systemd 可在 `/etc/mogate/environment` 中每行填写一个变量。切换到自有证书时，先移除服务启动参数中的 `-admin-tls-self-signed`，确保服务用户能读取证书和私钥，再执行 `sudo systemctl daemon-reload && sudo mogate-ctl restart`。
- `sudo mogate-ctl status` 显示实际控制台地址并检查 `/api/v1/health`。本机 HTTPS 探测允许自签证书。演示代理仍通过 `http://127.0.0.1:8080` 访问，开启管理 HTTPS 后，指向同一管理地址的旧 HTTP 演示上游会自动通过 HTTPS 访问 `/internal/echo`。

### 本地构建和发布

```bash
# 构建两个架构的 Linux 发布包及 SHA256SUMS，输出到 dist/
./scripts/build-release.sh
python3 scripts/test-installer.py

# 本地运行（macOS / Linux，复用上一步生成的前端资源）
CGO_ENABLED=0 go build -tags embed_ui -o bin/mogate ./cmd/mogate
./bin/mogate
```

将包含 [发布工作流](.github/workflows/release.yml) 的代码推送至 GitHub 后，在准备发布的提交上执行

```bash
git tag v1.0.0 && git push origin v1.0.0
```

推送 `v*` 标签会触发测试、前端构建、双架构打包和本地下载校验。通过后自动将 `mogate-linux-amd64.tar.gz`、`mogate-linux-arm64.tar.gz`、`SHA256SUMS` 和签名包 `SHA256SUMS.sigstore.json` 发布到 GitHub Releases。手动重建时，请在 Actions 的 Release 工作流中选择并输入同一个已有标签。

### 首次登录与密码恢复

管理员账号为 `admin`。直接启动二进制或容器时，首次启动自动生成的随机密码写入 `<data-dir>/initial-admin-password`，权限为 `0600`。服务日志只记录文件路径，不记录明文密码。修改密码后该文件会自动删除。

一键安装脚本使用 `-init-only` 单独初始化数据库。可在终端输入并确认自定义密码，直接回车或使用 `--non-interactive` 时，若未提供密码，脚本会生成 **16 位随机强密码**，仅在安装完成时显示一次。请妥善保存，避免将安装输出写入日志。

使用随机密码首次登录后，必须先修改密码才能进入控制台。新密码至少 8 个字符、最多 72 字节，且不能与原密码相同。修改后当前浏览器会自动更新登录凭据，旧令牌随即失效。

- 无人值守部署可通过安全的环境变量注入 `MOGATE_ADMIN_PASSWORD`（8–72 字节）。自定义初始密码不会回显，也不会强制首登改密。初始化后请移除该变量。已有数据库升级保留原账号和密码，建议仍使用旧默认密码的管理员立即改密。
- 只初始化数据库可执行 `./bin/mogate -data-dir ./data -init-only`，不会启动监听端口。仅在新生成密码时向标准输出写入一行密码。可加 `-init-password-stdin` 从标准输入读取一行自定义密码，避免通过命令行参数传递密码。
- 遗失密码时，在安装服务器上执行 `sudo mogate-ctl reset-password`。直接运行二进制时，可用服务账号执行 `./bin/mogate -data-dir ./data -reset-password-stdin`，从标准输入提供新密码。请指定实际数据目录。
- 丢失验证器时，在安装服务器执行 `sudo mogate-ctl disable-2fa` 或 `sudo mogate-ctl disable-2fa admin`，也可选择菜单第 8 项「应急关闭 2FA 双因素认证」。确认后会清除 admin 的原有 2FA 密钥，请在恢复登录后立即重新绑定。当前仅支持 admin。

## 2C4G 部署与可选引擎扩展
* **裸机 systemd 部署**：见 [deploy/mogate.service](deploy/mogate.service)（默认限制 `MemoryMax=512M`）。
* **单容器部署**。按 [deploy/Dockerfile](deploy/Dockerfile) 构建镜像后，运行 `docker run -d --name mogate -p 127.0.0.1:9443:9443 -p 8080:8080 -v mogate-data:/var/lib/mogate mogate`。容器内监听 `:9443` 并启用自签 HTTPS，宿主机仅在回环地址发布管理端口。用 `docker exec mogate cat /var/lib/mogate/initial-admin-password` 读取初始密码，在宿主机访问 `https://127.0.0.1:9443` 并修改密码。
* **联动 CrowdSec**。集群只需在主控配置 CrowdSec。首次安装可在主控运行 `sudo mogate-ctl crowdsec enable`，已有可用的主控无需重装。主控从 LAPI 拉取决策，子节点经 Fleet 同步，仅在开启 CrowdSec 的站点生效。启用日志回传后，主控将本地及节点上报的相关攻击事件写入同一份 JSONL。无需对外开放 8081。部署示例见 [deploy/docker-compose.crowdsec.yml](deploy/docker-compose.crowdsec.yml) 与 [deploy/crowdsec/](deploy/crowdsec/)。
  - 升级时先更新主控，再更新所有子节点。旧节点不能使用集中决策，获取新版策略后会停用原有直连。新节点首次成功应用快照后会覆盖旧的 LAPI 配置。若曾下发密钥，建议所有节点升级后在主控轮换。若手动限制了反向代理路由，需允许已认证的 `GET /api/v1/fleet/crowdsec`。
  - 主控不可达时，运行中的节点保留最近一次成功同步的名单，过期决策自动失效。缓存不跨进程重启。随附 Compose 默认关闭在线社区情报。
* **高配接入 open-appsec**：见 [deploy/docker-compose.openappsec.yml](deploy/docker-compose.openappsec.yml)（高级模型请按官方指引自行下载至本地挂载，勿二次分发模型包）。

## 文档索引
* [单机实测报告](docs/BENCHMARK_REPORT.md)
* [产品需求文档 (PRD)](docs/PRD.md)
* [系统架构设计 (ARCHITECTURE)](docs/ARCHITECTURE.md)
* [网关配置与迁移指南](docs/WEB_GATEWAY.md)
* [接口契约 (API_SPEC)](docs/API_SPEC.md)
* [视觉与交互设计规范 (DESIGN)](docs/DESIGN.md)

## 开源生态与致谢

墨关 MoGate 集成并致谢以下优秀开源项目（完整归属见 [NOTICE](NOTICE)）：

* **[OWASP Coraza WAF](https://github.com/corazawaf/coraza)**（Apache 2.0）— 内嵌 L7 WAF 规则执行引擎
* **[OWASP Core Rule Set (CRS)](https://github.com/corazawaf/coraza-coreruleset)**（Apache 2.0）— 标准 Web 攻击检测规则集
* **[CrowdSec](https://github.com/crowdsecurity/crowdsec)**（MIT，可选联动）— 行为分析与封禁决策引擎（其 CAPI 社区情报遵循官方条款，不随包分发）
* **[open-appsec](https://github.com/openappsec/openappsec)**（Apache 2.0 核心，可选联动）— 机器学习异常检测引擎（专有高级模型不随包分发）
* **基础组件**：`modernc.org/sqlite`、`quic-go`、`go-redis`、`brotli`、`klauspost/compress`、`React`、`Apache ECharts`、`Lucide`

## 许可证

[Apache License 2.0](LICENSE)。第三方组件和数据遵循各自的许可证。
