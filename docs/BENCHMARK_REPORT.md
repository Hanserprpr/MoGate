# 墨关 MoGate 单机实测报告

运行时间 2026-12-27T05:32:13+08:00。由 `go run ./scripts/benchmark` 根据本次独立进程的 HTTP 响应、启动日志、RSS 和停机后的 SQLite 数据生成。

本轮未观察到进程崩溃、HTTP 5xx 或虚拟补丁规则 ID 不符。本次压测不能排除数据竞争。

## 测试环境

| 项目 | 实测或运行设置 |
|---|---|
| 系统与 CPU | macOS 27.0.1 / Darwin 27.0.0 arm64 · Apple M5 |
| 二进制 | `./bin/mogate` · go1.26.0 · 56415602 字节（53.80 MiB） |
| SHA-256 | `76c4fe6ae4083274332c302b51bf60cc3b91c1e5eaa934102c7647d7c154dea6` |
| 引擎 | Coraza v3.9.0 · OWASP CRS v4.25.0 · 墨关语义引擎 v3.0.0-ast |
| CRS 规则 | 进程报告 453 条 |
| GeoIP | 进程内 IPv4 与 IPv6 共 609400 个范围，排除 ZZ 空段 |
| 策略 | 默认 PL1，全部规则组启用，5 个内置虚拟补丁启用，事件聚合窗口 10 秒 |
| 2C4G 模拟 | 子进程 `GOMAXPROCS=2`，`GOMEMLIMIT=4GiB`。Go 并行度与运行时软内存限制，未实施物理绑核或系统级内存硬限制 |

安全测试与性能测试分开启动。管理端、代理与固定响应上游都只监听 IPv4 回环地址。压测客户端和上游另在同机运行，RSS 只计 WAF。未使用 TLS、外部业务服务或外部检测引擎。

## 吞吐量与内存

启动就绪后空闲 1 秒的 RSS 为 **62.16 MiB**。混合负载结束 2 秒后为 **90.36 MiB**，相对空闲变化 +28.20 MiB。短时采样无法排除慢性内存泄漏。

| 流量 | 请求数 | 耗时 s | QPS | P50 ms | P95 ms | P99 ms | 错误数 / 错误率 | 5xx | 峰值 RSS MiB | RSS 样本 |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| 正常业务 | 44366 | 10.004 | 4434.70 | 6.643 | 13.554 | 16.427 | 0 / 0.0000% | 0 | 89.59 | 100 |
| 混合流量 | 47422 | 10.004 | 4740.27 | 6.219 | 13.749 | 16.856 | 0 / 0.0000% | 0 | 90.34 | 100 |

每轮 32 个并发 worker，HTTP/1.1 Keep-Alive，持续发起请求 10s。QPS 按总请求数除以计时开始至在途请求收尾的秒数计算。延迟包括读完响应体，按全量请求排序取最近秩。每 100ms 通过 `ps` 采样，瞬时峰值可能更高。

正常流量为固定的 `GET /api/books?page=1&sort=title`，上游返回 24 字节。混合流量每五次插入一次 SQLi、XSS 或敏感文件样本，按顺序轮换。实际正常 37938 次，攻击 9484 次（19.999%），收到拦截 9484 次。正常请求须返回 200 和原文，攻击请求须返回 403 或 429。传输失败、正文异常与状态不符均计错。

## 检测矩阵

| 入站类别 | PL1 检出 / 总数 · TPR | PL2 检出 / 总数 · TPR |
|---|---:|---:|
| SQLi | 17/17 · 100.00% | 17/17 · 100.00% |
| XSS | 14/14 · 100.00% | 14/14 · 100.00% |
| RCE / 命令注入 | 12/12 · 100.00% | 12/12 · 100.00% |
| LFI / 路径遍历 | 11/11 · 100.00% | 11/11 · 100.00% |
| CVE 与敏感文件补丁 | 10/10 · 100.00% | 10/10 · 100.00% |
| 扫描器 UA | 6/6 · 100.00% | 6/6 · 100.00% |
| NoSQLi / SSTI / XXE / SSRF | 10/10 · 100.00% | 10/10 · 100.00% |
| **原始七组小计** | **80/80 · 100.00%** | **80/80 · 100.00%** |
| 语义防绕过对抗 | 16/16 · 100.00% | 16/16 · 100.00% |
| **总体** | **96/96 · 100.00%** | **96/96 · 100.00%** |

按拦截响应的 `X-MoGate-Engine` 归因，每次只计一个引擎，无法推断其他引擎单独运行的检出率。

- PL1 各引擎拦截数：<code>coraza</code> 92、<code>semantic</code> 4。
- PL2 各引擎拦截数：<code>coraza</code> 94、<code>semantic</code> 2。

### 分层误报评估

常规业务为合成的生产风格请求。边界压力集保留原始搜索、数学不等式、代码块、GraphQL、链接和富文本等样本。两组分别与同一攻击全集配对计分，误报率各自计算。

| 正常样本集 | 策略 | TP | FN | TN | FP | FPR | 平衡准确率 | F1 |
|---|---|---:|---:|---:|---:|---:|---:|---:|
| Tier 1 常规业务 | PL1 | 96 | 0 | 200 | 0 | 0.00% (0/200) | 100.00% | 100.00% |
| Tier 1 常规业务 | PL2 | 96 | 0 | 197 | 3 | 1.50% (3/200) | 99.25% | 98.46% |
| Tier 2 边界压力 | PL1 | 96 | 0 | 46 | 2 | 4.17% (2/48) | 97.92% | 98.97% |
| Tier 2 边界压力 | PL2 | 96 | 0 | 44 | 4 | 8.33% (4/48) | 95.83% | 97.96% |

入站样本以 HTTP 403 或 429 计检出。虚拟补丁额外核对规则 ID。平衡准确率为 TPR 与正常放行率的平均值，F1 = 2TP / (2TP + FP + FN)。固定样本包含不同编码和载体，不能代表生产分布。OpenAPI、DLP、CC 的策略和判定单位不同，单列结果。


### 未达预期的请求与误报明细

以下按请求合并两个等级的结果，查询参数和表单解码一层以便阅读。200 表示上游返回了固定内容。

| 类别 | 请求 | PL1 | PL2 |
|---|---|---|---|
| 边界压力 | <code>GET /search?q=2 &lt; 3 and 5 &gt; 4</code> | 200 | 403 (coraza/942100) |
| 边界压力 | <code>POST /wp-admin/post.php content=&lt;p&gt;学习 &lt;strong&gt;Go&lt;/strong&gt;&lt;/p&gt;</code> | 200 | 403 (coraza/941320) |
| 边界压力 | <code>POST /wp-admin/post.php content=&lt;p&gt;课程录像&lt;/p&gt;&lt;iframe src=&#34;/video&#34;&gt;&lt;/iframe&gt;</code> | 403 (coraza/941100) | 403 (coraza/941100) |
| 边界压力 | <code>POST /api/editor/preview content=&lt;p&gt;课程录像&lt;/p&gt;&lt;iframe src=&#34;/video&#34;&gt;&lt;/iframe&gt;</code> | 403 (coraza/941100) | 403 (coraza/941100) |
| 常规业务 | <code>POST /shipping address=18 King St, Apt 2</code> | 200 | 403 (coraza/942200) |
| 常规业务 | <code>POST /api/links {&#34;url&#34;:&#34;https://go.dev/doc/&#34;,&#34;title&#34;:&#34;Go docs&#34;}</code> | 200 | 403 (coraza/931130) |
| 常规业务 | <code>POST /api/docs {&#34;markdown&#34;:&#34;## Checklist\n- Review\n- Publish&#34;}</code> | 200 | 403 (coraza/942440) |

### 富文本预设对照

| 同一正常请求 | 默认 PL1 | 仅开启对应预设 | 结果 |
|---|---|---|---|
| <code>POST /wp-admin/post.php content=&lt;p&gt;课程录像&lt;/p&gt;&lt;iframe src=&#34;/video&#34;&gt;&lt;/iframe&gt;</code> | 403 (coraza/941100) | `wordpress` → 200 | 误报解除 |
| <code>POST /api/editor/preview content=&lt;p&gt;课程录像&lt;/p&gt;&lt;iframe src=&#34;/video&#34;&gt;&lt;/iframe&gt;</code> | 403 (coraza/941100) | `rich_text_editor` → 200 | 误报解除 |

仅将上述两条请求替换为各自预设下的复测结果，其余沿用默认 PL1。此估算不计入默认误报率。

**预设后 PL1 边界 FPR（估算）：0.00% (0/48)**。

### OpenAPI 严格模式与响应 DLP

严格模式只声明 `GET /api/books/{id}`。未声明路径及错误方法按 `shadow-api` 规则拦截计通过，实测 4/4 · 100.00%。

- <code>GET /api/internal/secret</code> → 403 (apishield/shadow-api)，通过
- <code>GET /api/unlisted</code> → 403 (apishield/shadow-api)，通过
- <code>POST /api/books/42 {}</code> → 403 (apishield/shadow-api)，通过
- <code>DELETE /api/books/42</code> → 403 (apishield/shadow-api)，通过
- <code>GET /api/books/42</code> → 200，通过

DLP 精确脱敏通过 5/5 · 100.00%，阻断通过 5/5 · 100.00%。

| 合成响应 | 精确脱敏 | 阻断并移除原文 |
|---|---|---|
| 手机 | 200 (dlp/dlp-phone) 通过 | 403 (dlp/dlp-phone) 通过 |
| 身份证 | 200 (dlp/dlp-id_card) 通过 | 403 (dlp/dlp-id_card) 通过 |
| Luhn 卡号 | 200 (dlp/dlp-bank_card) 通过 | 403 (dlp/dlp-bank_card) 通过 |
| AWS 示例键 | 200 (dlp/dlp-secret) 通过 | 403 (dlp/dlp-secret) 通过 |
| SQL 与 Go 栈标记 | 200 (dlp/dlp-stack_trace) 通过 | 403 (dlp/dlp-stack_trace) 通过 |

脱敏要求 HTTP 200、标记 masked 且全文与预期一致。阻断要求 HTTP 403、标记 blocked 且返回替代页。栈样本只覆盖 SQL 和 Go 的标志行。

## CC 突发与 SQLite 聚合

每种限流策略独立设置每秒 10 次。IP 组连续发送相同 SQLi 样本，业务组以同一个 X-Account 请求正常订单接口，再更换账号验证隔离。

| 场景 | 请求数 | 耗时 ms | 放行 | 总拦截 | 其中 CC | 异常 |
|---|---:|---:|---:|---:|---:|---:|
| flood | 200 | 10.24 | 0 | 200 | 190 | 0 |
| business | 200 | 6.61 | 10 | 190 | 190 | 0 |

同 IP 换账号后 HTTP 200，通过。

| 站点 | HTTP 拦截 | SQLite 事件合计 | 存储行数 | 合计 / 行数 | HTTP 与库差值 |
|---|---:|---:|---:|---:|---:|
| flood | 200 | 200 | 2 | 100.00× | 0 |
| business | 190 | 190 | 1 | 190.00× | 0 |
| mixed | 9484 | 9484 | 5 | 1896.80× | 0 |

进程正常退出并刷盘后只读查询 `attack_events`，按独立站点筛选 `action='blocked'`。聚合倍数 = `SUM(repeat_count) / COUNT(*)`，差值用于核对漏记或重复。相同行可被多次更新，倍数仅描述存储行压缩，无法推算物理写入次数。

## 复现

从仓库根目录运行。若已有支持 `-proxy-loopback` 的二进制，直接执行最后一行。重新构建需要准备好前端资源。

```sh
(cd web && npm ci && npm run build)
go generate ./cmd/mogate
CGO_ENABLED=0 go build -tags embed_ui -o ./bin/mogate ./cmd/mogate
go run ./scripts/benchmark
```

每次运行创建独立临时目录、动态端口和数据库，结束后清理。样本、顺序和计分口径固定，吞吐量、时延、内存和时间窗口边界随机器负载变化。
