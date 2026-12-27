# 墨关 MoGate 系统架构设计 (ARCHITECTURE)

## 1. 总体分层架构

```text
                       ┌───────────────────────────────────────────┐
                       │   Browser (React + TS + Tailwind + ECharts)│
                       └─────────────────────┬─────────────────────┘
                                             │ REST API + SSE (/api/v1)
┌────────────────────────────────────────────▼───────────────────────────────┐
│                      墨关 MoGate Single Binary (Go)                           │
│                                                                            │
│  ┌──────────────────────────────┐     ┌──────────────────────────────────┐ │
│  │  Control Plane (:9443)       │     │  Data Plane (Site Ports, :8080+) │ │
│  │  - Gin/Chi REST API          │     │  - Multi-site Reverse Proxy      │ │
│  │  - SSE Live Event Hub        │◄────┤  - Dynamic Host Router + TLS     │ │
│  │  - Embedded Web UI (embed)   │     │                                  │ │
│  │  - Config Hot-Reloader       │────►│  ┌────────────────────────────┐  │ │
│  └──────────────┬───────────────┘     │  │   Unified Defense Pipeline │  │ │
│                 │                     │  │ 1. IP Whitelist/Blacklist  │  │ │
│                 ▼                     │  │ 2. CrowdSec Bouncer Cache  │  │ │
│  ┌──────────────────────────────┐     │  │ 3. CC Sliding Window Limit │  │ │
│  │  SQLite (WAL Mode, modernc)  │     │  │ 4. Coraza WAF + OWASP CRS  │  │ │
│  │  - Sites / Rules / Settings  │     │  │ 5. Custom Rules & Verdict  │  │ │
│  │  - Async Batch Attack Logs   │     │  └────────────────────────────┘  │ │
│  │  - Minute-level Metric Rollup│     └────────────────┬─────────────────┘ │
│  └──────────────────────────────┘                      │                   │
└────────────────────────────────────────────────────────┼───────────────────┘
                                                         │
             ┌───────────────────────────────────────────┼──────────────────┐
             ▼                                           ▼                  ▼
   ┌──────────────────┐                     ┌────────────────────┐  ┌──────────────┐
   │ Upstream Web App │                     │ CrowdSec (Optional)│  │ open-appsec  │
   │ (User's Backend) │                     │ LAPI Pull + Log    │  │ (Optional    │
   └──────────────────┘                     │ Feedback Loop      │  │ Sidecar/Hook)│
                                            └────────────────────┘  └──────────────┘
```

## 2. 目录所有权与并发开发边界

为了支持多代理高效并行开发且零冲突，严格遵守目录分工：

```text
mogate/
├── docs/                       # [PM 维护] 产品、架构、API 契约与 UI 设计规范
├── cmd/mogate/                 # [Go 后端] 主程序入口、CLI flags、优雅退出、embed 前端
├── internal/
│   ├── config/                 # [Go 后端] 启动配置与默认常量
│   ├── model/                  # [Go 后端] 数据模型与 API DTO
│   ├── storage/                # [Go 后端] SQLite WAL（使用纯 Go modernc.org/sqlite，免 CGO 跨平台编译）
│   ├── hub/                    # [Go 后端] SSE 事件广播中心 + 内存实时指标统计器
│   ├── proxy/                  # [Go 后端] 多站点反向代理、动态监听/路由、自定义拦截页渲染
│   ├── engine/
│   │   ├── pipeline.go         # [Go 后端] 统一引擎接口与分层检测管线
│   │   ├── ipfilter/           # [Go 后端] IP/CIDR 黑白名单内存匹配（radix/map）
│   │   ├── ratelimit/          # [Go 后端] 滑动窗口 CC 防护 + JS 挑战验证
│   │   ├── coraza/             # [Go 后端] Coraza v3 + OWASP CRS + 自定义规则热重载
│   │   ├── crowdsec/           # [Go 后端] CrowdSec LAPI Bouncer 流式客户端 + 告警日志输出
│   │   └── openappsec/         # [Go 后端] open-appsec 策略/日志采集与 Webhook 接入适配
│   └── api/                    # [Go 后端] REST API 路由、JWT 鉴权、内置攻击演练器、系统监控
├── web/                        # [前端独占] React + TS + Vite + Tailwind + ECharts 控制台
│   └── dist/                   # 构建产物，由 Go embed 打包进单二进制
└── deploy/                     # [打包部署] systemd 服务、轻量 Dockerfile、可选 CrowdSec/open-appsec 编排
```

## 3. 关键技术选型约束
1. **纯 Go SQLite（零 CGO）**：必须使用 `modernc.org/sqlite`（或等价纯 Go 驱动），开启 `PRAGMA journal_mode=WAL; PRAGMA synchronous=NORMAL; PRAGMA busy_timeout=5000;`。避免 CGO 带来的交叉编译和内存碎片问题。
2. **异步日志通道**：数据面拦截或放行请求后，通过带缓冲 channel（如 cap=4096）投递给后台批量写入协程（每 200ms 或满 100 条 flush 一次 SQLite），同时向 SSE Hub 推送实时事件，确保数据库 I/O 永不阻塞代理请求。
3. **热更新机制**：站点列表、IP 黑白名单、Coraza 规则集、CC 策略均采用 `atomic.Pointer` 或读写锁快照替换，控制台修改后毫秒级生效，不中断存量连接。
4. **首启即用体验**：首次启动自动创建默认管理员账号 `admin`（默认生成 16 位随机密码，首次登录必须改密，也可在初始化时指定密码）和一条本地演示测试站点（默认监听 `:8080`，指向内置回显/测试上游 `http://127.0.0.1:9443/internal/echo`），方便用户开箱即刻测试拦截效果。
5. **前端内嵌策略**：`cmd/mogate/embed.go` 在 `web/dist` 不存在时通过构建标签或占位静态目录优雅降级；生产构建先在 `web/` 运行 `npm run build`。回到仓库根目录，运行 `go generate ./cmd/mogate` 将 `web/dist` 打包为 `ui.zip`，再用 `go build -tags embed_ui ./cmd/mogate` 生成单二进制。
