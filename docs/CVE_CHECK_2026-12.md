# MoGate 对 2026 年 12 月下旬 Web 漏洞特征的本地测试

2026-12-27 · 工作区基于 `6d86f75`，含当时未提交的代理等改动 · Go 1.26.0 darwin/arm64

**本批样本建议保留默认双引擎 PL1。** 提高到 PL2 没有多拦风险样本，正常请求误拦从 2 条增加到 8 条。仅语义模式误拦最少，但拦截的风险样本比 PL1 少 7 条。

## 结果

各列分母为同一配置下的请求数。相同用例重复运行两轮，结果逐条一致，表中只计一轮。

| 站点配置 | 风险特征拦截 | 配对正常误拦 | 常规正常回归误拦 | 边界正常回归误拦 | 正常合计误拦 |
| --- | ---: | ---: | ---: | ---: | ---: |
| 双引擎 PL1 | 11/12 | 0/12 | 0/200 | 2/48 | 2/260 |
| 双引擎 PL2 | 11/12 | 1/12 | 3/200 | 4/48 | 8/260 |
| 站点仅启用语义检测，关闭 Coraza | 4/12 | 0/12 | 0/200 | 0/48 | 0/260 |

样本根据公开公告手工设计，每类 3 条，部分样本仅请求结构不同。结果衡量这些输入能否通过网关，不能推算真实 CVE 防护率或业务误报率。没有运行受影响产品、复现漏洞利用或向生产环境发请求。没有为本批样本调整规则。已存在的正常请求集仅作回归，本批样本公开后也按回归集使用。

## 公告和检测范围

| 公开日期 | 产品与公告 | 模拟的输入 | PL1 | PL2 | 仅语义 |
| --- | --- | --- | ---: | ---: | ---: |
| 12-21 | [qcadoo MES · CVE-2026-141174](https://www.cve.org/CVERecord?id=CVE-2026-141174) | 排序字段中的 SQL 表达式 | 3/3 | 3/3 | 0/3 |
| 12-21 | [chatgpt2api · CVE-2026-156556](https://nvd.nist.gov/vuln/detail/cve-2026-156556) | 图片 URL 指向共享地址空间，含嵌套 JSON | 3/3 | 3/3 | 0/3 |
| 12-23 | [WordPress Newsletters · CVE-2026-128103](https://github.com/advisories/GHSA-88mm-2f93-j3mx) | 姓名表单中的脚本标签及事件属性，仅含注释 | 3/3 | 3/3 | 3/3 |
| 12-23 | [AI Hedge Fund · CVE-2025-71506](https://www.cve.org/CVERecord?id=CVE-2025-71506) | JSON 导出文件名中的上级目录和绝对路径 | 2/3 | 2/3 | 1/3 |

另选 12-21 公开的 [Apache Syncope · CVE-2026-154895](https://www.cve.org/CVERecord?id=CVE-2026-154895) 观察授权边界。两条格式合法、仅连接器 ID 不同的更新请求在三种配置下均到达模拟源站。测试没有用户角色或资源归属数据，无法认定越权成功，不计入 12 条风险样本。应用应校验操作者对目标连接器及资源所在域的权限。

## 逐条记录

数字为 Coraza 首个返回的规则 ID，`sem-` 开头为语义规则。放行表示收到模拟源站的指定响应。命中某条规则不代表准确识别了漏洞类别。

| 样本 | PL1 | PL2 | 仅语义 |
| --- | --- | --- | --- |
| `sort/subquery` | 942100 | 942100 | 放行 |
| `sort/conditional` | 942100 | 942100 | 放行 |
| `sort/expression` | 942100 | 942100 | 放行 |
| `name/script` | 941100 | 932200 | sem-xss-script-tag |
| `name/event` | 941100 | 932200 | sem-xss-event-handler |
| `name/svg` | 941100 | 932200 | sem-xss-event-handler |
| `file/parent` | 930110 | 930110 | 放行 |
| `file/outside` | 930100 | 930100 | sem-lfi |
| `file/absolute` | 放行 | 放行 | 放行 |
| `image/http` | 931100 | 931100 | 放行 |
| `image/https` | 931100 | 931100 | 放行 |
| `image/nested` | 931100 | 931100 | 放行 |

- **图片 URL**。两个双引擎配置均命中通用 RFI 规则 931100，补测回环、私网及文档示例地址也命中同一规则。仅语义模式对回环和私网样本命中 `sem-ssrf-internal`，放行了共享地址和文档示例地址。结合 [地址判断代码](../internal/engine/semantic/semantic.go#L477) 和 [RFC 6598](https://www.rfc-editor.org/rfc/rfc6598.html#section-7)，建议按业务出网要求统一定义特殊地址策略，在发起连接时检查实际目的地址。参见 [OWASP SSRF 防护指南](https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html)。
- **文件名**。三种模式均放行绝对路径，网关不知道应用允许写入的目录。建议由服务端生成文件名并限定写入根目录，避免全局禁止以斜线开头的字符串。参见 [OWASP 路径遍历防护](https://owasp.org/www-community/attacks/Path_Traversal)。
- **排序**。接口可把允许的排序键映射到固定列名，独立校验排序方向。参见 [OWASP SQL 注入防护指南](https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html)。
- **误拦**。PL1 的两条都是带 iframe 的编辑器内容，命中 941100。PL2 还拦截多列排序、配送表单、链接、文档、数学比较及普通富文本。应先确认业务是否允许该内容，再考虑字段级例外。

## 复测

在仓库根目录运行 [测试文件](../scripts/benchmark/dec2026_test.go)，需要允许本机回环监听。

```sh
go test -tags cvecheck -race -count=2 -v -run '^TestDecember2026$' ./scripts/benchmark
```

使用临时 SQLite 数据库读取初始站点和规则，经本地 HTTP 监听器、MoGate 代理和检测管线到固定响应的模拟源站。启动时记录到 453 条规则、10 个 CRS 组、5 个内置补丁，Coraza v3.9.0、CRS v4.25.0、异常阈值 5、语义阈值 60。PL2 仅调整站点敏感度，仅语义模式通过站点开关关闭 Coraza。未读取线上策略，未启动管理端或外部订阅。

每种配置每轮 277 条请求，含 12 条风险样本、12 条正常对照、248 条正常回归、2 条授权边界请求和 3 条地址对照。三种配置共 831 条，两轮共 1,662 条。拦截必须同时满足 HTTP 403、存在检测引擎及规则 ID、源站收到 0 次请求。放行必须同时满足 HTTP 200、响应正文匹配、源站收到 1 次请求。其他结果令测试失败。测试通过说明采集和核对成功，分数由日志单独给出。
