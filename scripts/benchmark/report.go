package main

import (
	"crypto/sha256"
	"debug/buildinfo"
	"fmt"
	"html"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"time"

	"mogate/internal/engine/semantic"
)

type environment struct {
	os, cpu, goVersion, crs, coraza, semantic, hash, at string
	bytes                                               int
}

func command(name string, args ...string) string {
	out, _ := exec.Command(name, args...).Output()
	return strings.TrimSpace(string(out))
}

func inspect() (environment, error) {
	meta, err := buildinfo.ReadFile(binary)
	if err != nil {
		return environment{}, err
	}
	data, err := os.ReadFile(binary)
	if err != nil {
		return environment{}, err
	}
	e := environment{at: time.Now().Format(time.RFC3339), bytes: len(data), hash: fmt.Sprintf("%x", sha256.Sum256(data)), goVersion: meta.GoVersion}
	for _, dep := range meta.Deps {
		switch dep.Path {
		case "github.com/corazawaf/coraza-coreruleset/v4":
			e.crs = dep.Version
		case "github.com/corazawaf/coraza/v3":
			e.coraza = dep.Version
		}
	}
	if meta.Path != "mogate/cmd/mogate" || e.crs == "" || e.coraza == "" {
		return e, fmt.Errorf("unexpected binary %s", meta.Path)
	}
	e.os = command("uname", "-srm")
	if runtime.GOOS == "darwin" {
		e.os = "macOS " + command("sw_vers", "-productVersion") + " / " + e.os
		e.cpu = command("sysctl", "-n", "machdep.cpu.brand_string")
	} else {
		info, _ := os.ReadFile("/proc/cpuinfo")
		for line := range strings.SplitSeq(string(info), "\n") {
			key, v, _ := strings.Cut(line, ":")
			if strings.TrimSpace(key) == "model name" {
				e.cpu = strings.TrimSpace(v)
				break
			}
		}
	}
	if e.cpu == "" {
		e.cpu = runtime.GOARCH
	}
	return e, nil
}

type score struct{ n, hit, invalid, rejected int }

func pct(n, d int) float64    { return 100 * float64(n) / float64(d) }
func (v score) rate() float64 { return pct(v.hit, v.n) }
func (v score) cell() string {
	if v.n == 0 {
		return "—"
	}
	return fmt.Sprintf("%d/%d · %.2f%%", v.hit, v.n, v.rate())
}

func (b benchmark) tally(site, group string) score {
	var v score
	for _, c := range b.checks {
		benign := c.group == boundaryGroup || c.group == conventionalGroup
		if c.site != site || group != "" && c.group != group || group == "" && benign {
			continue
		}
		v.n++
		if c.ok {
			v.hit++
		}
		// Other explicit WAF 4xx rejections miss the requested status
		// contract, but they are neither transport failures nor origin passes.
		if !benign && c.r.err == nil && c.r.code >= 400 && c.r.code < 500 && !c.r.blocked() && c.r.rule != "" {
			v.rejected++
		} else if (site == "site-1" || site == "pl2") && !c.r.blocked() && !c.r.passed() {
			v.invalid++
		}
	}
	return v
}

func (b benchmark) attribution(site string) string {
	counts := make(map[string]int)
	for _, c := range b.checks {
		if c.site != site || c.group == conventionalGroup || c.group == boundaryGroup || !c.r.blocked() {
			continue
		}
		name := c.r.engine
		if name == "" {
			name = "未标明"
		}
		counts[name]++
	}
	var parts []string
	for _, name := range slices.Sorted(maps.Keys(counts)) {
		parts = append(parts, fmt.Sprintf("%s %d", code(name), counts[name]))
	}
	if len(parts) == 0 {
		return "无拦截"
	}
	return strings.Join(parts, "、")
}

func (b benchmark) presetBoundary() score {
	var v score
	replaced := 0
	for _, c := range b.checks {
		if c.site != "site-1" || c.group != boundaryGroup {
			continue
		}
		r := c.r
		for _, d := range b.checks {
			if (d.site == "wordpress" || d.site == "rich-text") && d.s == c.s {
				r = d.r
				replaced++
				break
			}
		}
		v.n++
		if r.passed() {
			v.hit++
		} else if !r.blocked() {
			v.invalid++
		}
	}
	if replaced != len(editors) || v.n != len(benign()) {
		v.invalid++
	}
	return v
}

func code(s string) string {
	return "<code>" + strings.NewReplacer("|", "&#124;", "`", "&#96;", "\n", " ").Replace(html.EscapeString(s)) + "</code>"
}

func (b benchmark) render() string {
	var buf strings.Builder
	p := func(format string, args ...any) { fmt.Fprintf(&buf, format, args...) }
	e := b.env
	p("# 墨关 MoGate 单机实测报告\n\n")
	p("运行时间 %s。由 `go run ./scripts/benchmark` 根据本次独立进程的 HTTP 响应、启动日志、RSS 和停机后的 SQLite 数据生成。\n\n", e.at)
	if len(b.issues) == 0 && len(b.loads) == 2 {
		p("本轮未观察到进程崩溃、HTTP 5xx 或虚拟补丁规则 ID 不符。本次压测不能排除数据竞争。\n\n")
	}
	if len(b.issues) > 0 {
		p("## 需要复核的异常\n\n")
		for _, s := range b.issues {
			p("- %s\n", code(s))
		}
		p("\n")
	}
	p("## 测试环境\n\n| 项目 | 实测或运行设置 |\n|---|---|\n")
	p("| 系统与 CPU | %s · %s |\n| 二进制 | `./bin/mogate` · %s · %d 字节（%.2f MiB） |\n| SHA-256 | `%s` |\n", e.os, e.cpu, e.goVersion, e.bytes, float64(e.bytes)/(1<<20), e.hash)
	fallback := e.semantic == ""
	if fallback {
		e.semantic = semantic.Version()
	}
	p("| 引擎 | Coraza %s · OWASP CRS %s · 墨关语义引擎 v%s |\n| CRS 规则 | 进程报告 %d 条 |\n| GeoIP | 进程内 IPv4 与 IPv6 共 %d 个范围，排除 ZZ 空段 |\n", e.coraza, e.crs, e.semantic, b.rules, b.ranges)
	if fallback {
		p("| 版本说明 | 管理接口未返回语义引擎版本，采用基准程序所链接的版本，未核实被测进程版本 |\n")
	}
	if b.patches > 0 {
		p("| 策略 | 默认 PL1，全部规则组启用，%d 个内置虚拟补丁启用，事件聚合窗口 %d 秒 |\n", b.patches, b.window)
	}
	p("| 2C4G 模拟 | 子进程 `GOMAXPROCS=2`，`GOMEMLIMIT=4GiB`。Go 并行度与运行时软内存限制，未实施物理绑核或系统级内存硬限制 |\n\n")
	p("安全测试与性能测试分开启动。管理端、代理与固定响应上游都只监听 IPv4 回环地址。压测客户端和上游另在同机运行，RSS 只计 WAF。未使用 TLS、外部业务服务或外部检测引擎。\n\n")
	if len(b.loads) > 0 {
		p("## 吞吐量与内存\n\n")
		p("启动就绪后空闲 1 秒的 RSS 为 **%.2f MiB**。", b.idle)
		if b.settled > 0 {
			p("混合负载结束 2 秒后为 **%.2f MiB**，相对空闲变化 %+.2f MiB。短时采样无法排除慢性内存泄漏。", b.settled, b.settled-b.idle)
		}
		p("\n\n| 流量 | 请求数 | 耗时 s | QPS | P50 ms | P95 ms | P99 ms | 错误数 / 错误率 | 5xx | 峰值 RSS MiB | RSS 样本 |\n|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|\n")
		for _, l := range b.loads {
			name := "正常业务"
			if l.site == "mixed" {
				name = "混合流量"
			}
			p("| %s | %d | %.3f | %.2f | %.3f | %.3f | %.3f | %d / %.4f%% | %d | %.2f | %d |\n", name, l.n, l.elapsed.Seconds(), l.qps(), l.percentile(50), l.percentile(95), l.percentile(99), l.errors, pct(l.errors, l.n), l.serverErrors, l.peak, l.samples)
		}
		p("\n每轮 %d 个并发 worker，HTTP/1.1 Keep-Alive，持续发起请求 %s。QPS 按总请求数除以计时开始至在途请求收尾的秒数计算。延迟包括读完响应体，按全量请求排序取最近秩。每 %s 通过 `ps` 采样，瞬时峰值可能更高。\n\n", workers, duration, interval)
		for _, l := range b.loads {
			if l.site == "mixed" {
				p("正常流量为固定的 `GET %s`，上游返回 %d 字节。混合流量每五次插入一次 SQLi、XSS 或敏感文件样本，按顺序轮换。实际正常 %d 次，攻击 %d 次（%.3f%%），收到拦截 %d 次。正常请求须返回 200 和原文，攻击请求须返回 403 或 429。传输失败、正文异常与状态不符均计错。\n\n", negative.path, len(okBody), l.n-l.positive, l.positive, pct(l.positive, l.n), l.blocked)
			}
		}
	}
	p("## 检测矩阵\n\n| 入站类别 | PL1 检出 / 总数 · TPR | PL2 检出 / 总数 · TPR |\n|---|---:|---:|\n")
	for _, g := range attacks() {
		p("| %s | %s | %s |\n", g.name, b.tally("site-1", g.name).cell(), b.tally("pl2", g.name).cell())
	}
	core := func(site string) string {
		a, extra := b.tally(site, ""), b.tally(site, evasionGroup)
		return score{n: a.n - extra.n, hit: a.hit - extra.hit}.cell()
	}
	p("| **原始七组小计** | **%s** | **%s** |\n", core("site-1"), core("pl2"))
	p("| %s | %s | %s |\n", evasionGroup, b.tally("site-1", evasionGroup).cell(), b.tally("pl2", evasionGroup).cell())
	p("| **总体** | **%s** | **%s** |\n\n", b.tally("site-1", "").cell(), b.tally("pl2", "").cell())
	p("按拦截响应的 `X-MoGate-Engine` 归因，每次只计一个引擎，无法推断其他引擎单独运行的检出率。\n\n")
	for _, site := range []string{"site-1", "pl2"} {
		p("- %s 各引擎拦截数：%s。\n", level(site), b.attribution(site))
	}
	p("\n### 分层误报评估\n\n常规业务为合成的生产风格请求。边界压力集保留原始搜索、数学不等式、代码块、GraphQL、链接和富文本等样本。两组分别与同一攻击全集配对计分，误报率各自计算。\n\n")
	p("| 正常样本集 | 策略 | TP | FN | TN | FP | FPR | 平衡准确率 | F1 |\n|---|---|---:|---:|---:|---:|---:|---:|---:|\n")
	for _, tier := range []struct {
		name, group string
		size        int
	}{
		{"Tier 1 常规业务", conventionalGroup, len(conventionalBenign())},
		{"Tier 2 边界压力", boundaryGroup, len(benign())},
	} {
		for _, site := range []string{"site-1", "pl2"} {
			a, n := b.tally(site, ""), b.tally(site, tier.group)
			if a.invalid+n.invalid > 0 || n.n != tier.size || a.n != 96 {
				p("| %s | %s | 异常或不完整，未评分 | — | — | — | — | — | — |\n", tier.name, level(site))
				continue
			}
			fp, fn := n.n-n.hit, a.n-a.hit
			p("| %s | %s | %d | %d | %d | %d | %.2f%% (%d/%d) | %.2f%% | %.2f%% |\n", tier.name, level(site), a.hit, fn, n.hit, fp, pct(fp, n.n), fp, n.n, (a.rate()+n.rate())/2, pct(2*a.hit, 2*a.hit+fp+fn))
		}
	}
	p("\n入站样本以 HTTP 403 或 429 计检出。虚拟补丁额外核对规则 ID。平衡准确率为 TPR 与正常放行率的平均值，F1 = 2TP / (2TP + FP + FN)。固定样本包含不同编码和载体，不能代表生产分布。OpenAPI、DLP、CC 的策略和判定单位不同，单列结果。\n\n")
	for _, site := range []string{"site-1", "pl2"} {
		a := b.tally(site, "")
		if a.rejected > 0 {
			p("- %s 的 %d 个未命中样本中，%d 个由 WAF 以其他 4xx 状态拒绝，按指定口径计入 FN。其余 %d 个返回上游正文。\n", level(site), a.n-a.hit, a.rejected, a.n-a.hit-a.rejected-a.invalid)
		}
	}
	p("\n### 未达预期的请求与误报明细\n\n")
	p("以下按请求合并两个等级的结果，查询参数和表单解码一层以便阅读。200 表示上游返回了固定内容。\n\n| 类别 | 请求 | PL1 | PL2 |\n|---|---|---|---|\n")
	for _, c := range b.checks {
		if c.site != "site-1" {
			continue
		}
		for _, d := range b.checks {
			if d.site == "pl2" && c.s == d.s && (!c.ok || !d.ok) {
				name := c.group
				if name == boundaryGroup {
					name = "边界压力"
				}
				p("| %s | %s | %s | %s |\n", name, code(c.s.describe()), c.r, d.r)
			}
		}
	}
	p("\n### 富文本预设对照\n\n| 同一正常请求 | 默认 PL1 | 仅开启对应预设 | 结果 |\n|---|---|---|---|\n")
	for _, c := range b.checks {
		if c.site != "wordpress" && c.site != "rich-text" {
			continue
		}
		for _, d := range b.checks {
			if d.site == "site-1" && c.s == d.s {
				outcome := "未消除误报或结果异常"
				if c.ok && d.r.blocked() {
					outcome = "误报解除"
				} else if c.ok && d.ok {
					outcome = "均正常放行"
				}
				p("| %s | %s | `%s` → %s | %s |\n", code(c.s.describe()), d.r, c.group, c.r, outcome)
			}
		}
	}
	p("\n仅将上述两条请求替换为各自预设下的复测结果，其余沿用默认 PL1。此估算不计入默认误报率。\n\n")
	if v := b.presetBoundary(); v.invalid == 0 {
		fp := v.n - v.hit
		p("**预设后 PL1 边界 FPR（估算）：%.2f%% (%d/%d)**。\n\n", pct(fp, v.n), fp, v.n)
	} else {
		p("预设后 PL1 边界 FPR：结果异常或不完整，未评分。\n\n")
	}
	p("### OpenAPI 严格模式与响应 DLP\n\n")
	p("严格模式只声明 `GET /api/books/{id}`。未声明路径及错误方法按 `shadow-api` 规则拦截计通过，实测 %s。\n\n", b.tally("strict", "OpenAPI").cell())
	for _, c := range b.checks {
		if c.site == "strict" {
			p("- %s → %s，%s\n", code(c.s.describe()), c.r, pass(c.ok))
		}
	}
	p("\nDLP 精确脱敏通过 %s，阻断通过 %s。\n", b.tally("mask", "").cell(), b.tally("block", "").cell())
	p("\n| 合成响应 | 精确脱敏 | 阻断并移除原文 |\n|---|---|---|\n")
	for _, c := range b.checks {
		if c.site == "mask" {
			for _, d := range b.checks {
				if d.site == "block" && c.group == d.group {
					p("| %s | %s %s | %s %s |\n", c.group, c.r, pass(c.ok), d.r, pass(d.ok))
				}
			}
		}
	}
	p("\n脱敏要求 HTTP 200、标记 masked 且全文与预期一致。阻断要求 HTTP 403、标记 blocked 且返回替代页。栈样本只覆盖 SQL 和 Go 的标志行。\n\n")
	p("## CC 突发与 SQLite 聚合\n\n")
	p("每种限流策略独立设置每秒 %d 次。IP 组连续发送相同 SQLi 样本，业务组以同一个 X-Account 请求正常订单接口，再更换账号验证隔离。\n\n", ccLimit)
	p("| 场景 | 请求数 | 耗时 ms | 放行 | 总拦截 | 其中 CC | 异常 |\n|---|---:|---:|---:|---:|---:|---:|\n")
	for _, t := range b.bursts {
		p("| %s | %d | %.2f | %d | %d | %d | %d |\n", t.site, t.n, float64(t.elapsed)/1e6, t.passed, t.blocked, t.cc, t.errors)
	}
	for _, t := range b.bursts {
		if t.site == "business" {
			p("\n同 IP 换账号后 HTTP %s，%s。\n", t.control, pass(t.control.passed()))
		}
	}
	p("\n| 站点 | HTTP 拦截 | SQLite 事件合计 | 存储行数 | 合计 / 行数 | HTTP 与库差值 |\n|---|---:|---:|---:|---:|---:|\n")
	row := func(id string, blocks int) {
		if a, ok := b.db[id]; ok {
			p("| %s | %d | %d | %d | %s | %d |\n", id, blocks, a.hits, a.rows, a.ratio(), blocks-a.hits)
		}
	}
	for _, t := range b.bursts {
		row(t.site, t.blocked)
	}
	for _, l := range b.loads {
		if l.site == "mixed" {
			row(l.site, l.blocked)
		}
	}
	p("\n进程正常退出并刷盘后只读查询 `attack_events`，按独立站点筛选 `action='blocked'`。聚合倍数 = `SUM(repeat_count) / COUNT(*)`，差值用于核对漏记或重复。相同行可被多次更新，倍数仅描述存储行压缩，无法推算物理写入次数。\n\n")
	p("## 复现\n\n从仓库根目录运行。若已有支持 `-proxy-loopback` 的二进制，直接执行最后一行。重新构建需要准备好前端资源。\n\n```sh\n(cd web && npm ci && npm run build)\ngo generate ./cmd/mogate\nCGO_ENABLED=0 go build -tags embed_ui -o ./bin/mogate ./cmd/mogate\ngo run ./scripts/benchmark\n```\n\n每次运行创建独立临时目录、动态端口和数据库，结束后清理。样本、顺序和计分口径固定，吞吐量、时延、内存和时间窗口边界随机器负载变化。\n")
	return buf.String()
}

func level(site string) string {
	if site == "pl2" {
		return "PL2"
	}
	return "PL1"
}
func pass(ok bool) string {
	if ok {
		return "通过"
	}
	return "失败"
}

func (b benchmark) write() error {
	f, err := os.CreateTemp(filepath.Dir(reportPath), ".benchmark-*.md")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if _, err = f.WriteString(b.render()); err == nil {
		err = f.Chmod(0644)
	}
	if e := f.Close(); err == nil {
		err = e
	}
	if err != nil {
		return err
	}
	return os.Rename(f.Name(), reportPath)
}
