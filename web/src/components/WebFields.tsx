import { Select } from './Select'
import { useQuery } from '../lib/hooks'
import { cacheError, isStatusReturn } from '../lib/web'
import type { AppGateway, HeaderRule, HTTPPolicy, ProxyOptions, Rewrite, VariableMap, WebConfig } from '../lib/web'
import { Amount, Conditions, Disclosure, RedirectCode, Rules, Tokens } from './WebControls'
import { Field, FieldGroup, NumberInput, Switch } from './ui'

type GroupProps<T> = { value: T; patch: (p: Partial<T>) => void }

const variableHelp = '可使用 $host、$uri、$request_uri、$remote_addr、$remote_port、$request_id、$http_请求头名、$arg_参数名及自定义变量。'

function Headers({ label, value, onChange }: { label: string; value?: HeaderRule[]; onChange: (h: HeaderRule[]) => void }) {
  return (
    <Rules<HeaderRule> label={label} value={value} initial={{ name: '', op: 'set' }} max={64} onChange={onChange}>
      {(h, patch) => (
        <>
          <div className="grid gap-2 sm:grid-cols-[7rem_1fr]">
            <Field label="操作">
              <Select value={h.op ?? 'set'} onValue={(choice) => patch({
                op: choice as HeaderRule['op'], value: choice === 'remove' ? undefined : h.value,
              })}>
                <option value="set">覆盖</option><option value="add">追加</option><option value="remove">移除</option>
              </Select>
            </Field>
            <Field label="名称" required>
              <input className="input num" placeholder="X-Request-ID" value={h.name} onChange={(e) => patch({ name: e.target.value })} />
            </Field>
          </div>
          {h.op !== 'remove' && <Field label="值"><input className="input num" placeholder="$request_id" value={h.value ?? ''} onChange={(e) => patch({ value: e.target.value })} /></Field>}
        </>
      )}
    </Rules>
  )
}

function Rewrites({ value, patch }: GroupProps<HTTPPolicy>) {
  return (
    <Rules<Rewrite> label="重写规则" value={value.rewrites} initial={{ pattern: '', replacement: '', rematch: true }} max={64} onChange={(rewrites) => patch({ rewrites })}>
      {(r, set) => (
        <>
          <Conditions value={r.when} onChange={(when) => set({ when })} />
          {!!r.set?.length && <Rules label="变量赋值" value={r.set} initial={{ name: '', value: '' }} max={64} onChange={(items) => set({ set: items })}>
            {(a, change) => (
              <div className="grid gap-2 sm:grid-cols-2">
                <Field label="变量名（不含 $）"><input className="input num" value={a.name} onChange={(e) => change({ name: e.target.value })} /></Field>
                <Field label="赋值模板"><input className="input num" value={a.value} onChange={(e) => change({ value: e.target.value })} /></Field>
              </div>
            )}
          </Rules>}
          {isStatusReturn(r) ? (
            <p className="text-xs leading-5 text-ink-2">条件匹配时直接返回 HTTP {r.code}，不转发到上游。</p>
          ) : r.nginx_return ? (
            <Field label={`返回 ${r.code} 跳转`} hint="仅使用目标模板中的查询参数。">
              <input className="input num" value={r.replacement} onChange={(e) => set({ replacement: e.target.value })} />
            </Field>
          ) : !r.pattern && !!r.set?.length ? <p className="text-xs text-ink-2">赋值后继续执行下一条规则。</p> : <>
          <div className="grid gap-2 sm:grid-cols-[minmax(0,1fr)_11rem]">
            <Field label="正则表达式（RE2）" required>
              <input className="input num" placeholder="^/old/(.*)$" value={r.pattern} onChange={(e) => set({ pattern: e.target.value })} />
            </Field>
            <RedirectCode internal value={r.code} onChange={(code) => set({ code, rematch: !code })} />
          </div>
          <Field label="目标地址" required hint={r.code ? '本地路径或固定的 HTTP(S) 地址。可引用 $1 等捕获组。' : '站内绝对路径，可使用 $1 等捕获组。'}>
            <input className="input num" placeholder="/new/$1" value={r.replacement} onChange={(e) => set({ replacement: e.target.value })} />
          </Field>
          <div className="flex flex-wrap gap-x-4 gap-y-2">
            <Switch showLabel label="忽略大小写" checked={!!r.ignore_case} onChange={(ignore_case) => set({ ignore_case })} />
            <Switch showLabel label="丢弃原查询参数" checked={!!r.drop_query} onChange={(drop_query) => set({ drop_query })} />
            {!r.code && <Switch showLabel label="重新匹配路径" checked={!!r.rematch} onChange={(rematch) => set({ rematch })} />}
          </div>
          </>}
        </>
      )}
    </Rules>
  )
}

function ProxyFields({ value: p, patch }: GroupProps<ProxyOptions>) {
  return (
    <>
      <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
        <Amount label="连接上游超时（秒）" value={p.connect_timeout_sec} max={86400} onChange={(connect_timeout_sec) => patch({ connect_timeout_sec })} />
        <Amount label="读取上游超时（秒）" value={p.read_timeout_sec} max={86400} onChange={(read_timeout_sec) => patch({ read_timeout_sec })} />
        <Amount label="发送到上游超时（秒）" value={p.send_timeout_sec} max={86400} onChange={(send_timeout_sec) => patch({ send_timeout_sec })} />
        <Amount label="读取客户端超时（秒）" value={p.client_timeout_sec} max={86400} onChange={(client_timeout_sec) => patch({ client_timeout_sec })} />
        <Field label="重试次数（最多 5 次）" hint="留空沿用默认值，填 0 关闭。仅重试无正文的 GET、HEAD 和 OPTIONS。">
          <NumberInput min={0} max={5} value={p.retries ?? NaN} placeholder="默认" onValue={(retries) => patch({ retries: Number.isNaN(retries) ? undefined : retries })} />
        </Field>
        <Amount label="请求体上限（字节）" value={p.max_body_bytes} max={2 ** 40} onChange={(max_body_bytes) => patch({ max_body_bytes })} />
        {(['request_buffering', 'buffering'] as const).map((field) => (
          <Field key={field} label={field === 'buffering' ? '响应缓冲' : '请求缓冲'}>
            <Select value={p[field] ?? ''} onValue={(choice) => patch({ [field]: choice || undefined })}>
              <option value="">使用默认设置</option><option value="on">开启缓冲</option>
              <option value="off">{field === 'buffering' ? '立即发送（流式）' : '流式上传'}</option>
            </Select>
          </Field>
        ))}
        {p.buffering === 'on' && <Amount label="响应预读（KiB）" value={p.buffer_kb} placeholder="默认 64" max={16384} onChange={(buffer_kb) => patch({ buffer_kb })} />}
      </div>
      <p className="text-xs leading-5 text-ink-3">SSE 和 gRPC 跳过响应预读。防护引擎需要读取请求体时，仍会先执行检查。</p>
      <div className="grid gap-3 sm:grid-cols-2">
        <Amount label="下载限速（KiB/s）" value={p.limit_rate_kb} max={2 ** 24} onChange={(limit_rate_kb) => patch({ limit_rate_kb })} />
        <Amount label="前多少 KiB 不限速" value={p.limit_after_kb} max={2 ** 30} onChange={(limit_after_kb) => patch({ limit_after_kb })} />
      </div>
    </>
  )
}

function ResponseFields({ value: p, patch, local }: GroupProps<HTTPPolicy> & { local?: boolean }) {
  const { compression: cp, cache } = p
  const smart = cache?.smart_ttl != null
  const mode = !cache ? (local ? 'inherit' : 'off') : smart ? 'smart' : cache.ttl === 0 ? 'off' : 'fixed'
  const changeCache = (choice: string) => {
    if (choice === 'inherit' || choice === 'off') {
      patch({ cache: local && choice === 'off' ? { ttl: 0 } : undefined })
      return
    }
    const seconds = cache?.smart_ttl || cache?.ttl || 60
    patch({ cache: { ...cache, ttl: choice === 'fixed' ? seconds : 0, smart_ttl: choice === 'smart' ? seconds : undefined } })
  }
  return (
    <>
      <Disclosure title="代理缓存" active={!!cache} hint={smart ? '智能缓存仅保存源站明确给出有效期的匿名 GET 响应。' : '仅用于可公开共享的匿名 GET 响应。各节点独立使用内存缓存。'}>
        <Field label={local ? '此路径的缓存策略' : '站点缓存策略'} hint={
          mode === 'smart' ? '按源站的 s-maxage、max-age 或 Expires 决定有效期。未声明有效期时不缓存，相同请求可合并回源。'
          : mode === 'fixed' ? '源站未声明有效期时使用下方时长。源站要求更短的有效期或禁止缓存时，遵循源站设置。'
          : mode === 'inherit' ? '沿用站点的缓存策略和容量。' : '每次请求都回源。'
        }>
          <Select value={mode} onValue={changeCache}>
            {local && <option value="inherit">沿用站点设置</option>}
            <option value="off">关闭代理缓存</option>
            <option value="smart">智能缓存</option>
            <option value="fixed">固定有效期</option>
          </Select>
        </Field>
        {cache && mode !== 'off' && (
          <>
            <div className="grid gap-3 sm:grid-cols-2">
              <Amount label={smart ? '有效期上限（秒）' : '有效期（秒）'} value={cache.smart_ttl ?? cache.ttl}
                min={1} max={31536000} placeholder="1–31536000" error={cacheError(cache)}
                onChange={(seconds) => patch({ cache: smart ? { ...cache, smart_ttl: seconds } : { ...cache, ttl: seconds || NaN } })} />
              <Amount label="上游故障时可延用（秒）" value={cache.stale} max={604800} onChange={(stale) => patch({ cache: { ...cache, stale } })} />
              <Amount label="总容量（MiB）" value={cache.max_mb} max={512} placeholder="默认 32" onChange={(max_mb) => patch({ cache: { ...cache, max_mb } })} />
              <Amount label="单个响应上限（KiB）" value={cache.object_kb} max={16384} placeholder="默认 1024" onChange={(object_kb) => patch({ cache: { ...cache, object_kb } })} />
            </div>
            <Field label="附加缓存键" hint="域名、路径和查询串等仍用于隔离缓存。可在站点运行详情中清空。">
              <input className="input num" placeholder="$http_accept_language" value={cache.key ?? ''} onChange={(e) => patch({ cache: { ...cache, key: e.target.value } })} />
            </Field>
          </>
        )}
      </Disclosure>
      <Disclosure title="响应压缩" active={!!cp} hint="按客户端支持的编码和响应类型选择 Gzip 或 Brotli。">
        <Switch label={local ? '单独配置此路径的压缩' : '配置压缩'} showLabel checked={!!cp} onChange={(v) => patch({ compression: v ? { gzip: true } : undefined })} />
        {cp && (
          <>
            <div className="flex flex-wrap gap-4">
              <Switch label="Gzip" showLabel checked={!!cp.gzip} onChange={(gzip) => patch({ compression: { ...cp, gzip } })} />
              <Switch label="Brotli" showLabel checked={!!cp.brotli} onChange={(brotli) => patch({ compression: { ...cp, brotli } })} />
            </div>
            <div className="grid gap-3 sm:grid-cols-2">
              <Amount label="压缩等级（1–9）" value={cp.level} placeholder="默认" max={9} onChange={(level) => patch({ compression: { ...cp, level } })} />
              <Amount label="最小体积（字节）" value={cp.min_bytes} max={2 ** 24} placeholder="默认" onChange={(min_bytes) => patch({ compression: { ...cp, min_bytes } })} />
            </div>
            <Tokens label="MIME 类型" hint="空格分隔。留空使用内置类型。" placeholder="text/html application/json" value={cp.types} onChange={(types) => patch({ compression: { ...cp, types } })} />
          </>
        )}
      </Disclosure>
      <Disclosure title="自定义错误页" active={!!p.error_pages?.length} hint="为 4xx、5xx 配置 HTML 内容或指定节点上的 HTML 文件。">
        <Field label="接管上游错误响应">
          <Select value={p.intercept_errors ?? ''} onValue={(choice) => patch({ intercept_errors: choice as HTTPPolicy['intercept_errors'] || undefined })}>
            <option value="">默认或继承上级</option><option value="off">透传上游返回的错误</option><option value="on">使用错误页规则</option>
          </Select>
        </Field>
        {local && <Switch showLabel label="用本路径的错误页替代全部上级错误页" checked={!!p.replace_error_pages} onChange={(replace_error_pages) => patch({ replace_error_pages })} />}
        <Rules<NonNullable<HTTPPolicy['error_pages']>[number]> label="错误页" value={p.error_pages} initial={{ code: 404, html: '' }} max={32} onChange={(error_pages) => patch({ error_pages })}>
          {(page, set) => (
            <>
              <div className="grid gap-3 sm:grid-cols-2">
                <Amount label="状态码" value={page.code} min={400} max={599} onChange={(code) => set({ code })} />
                <Field label="页面来源">
                  <Select value={page.named != null ? 'named' : page.file == null ? 'html' : 'file'} onValue={(choice) => set({
                    named: choice === 'named' ? '@' : undefined, status: undefined,
                    html: choice === 'html' ? '' : undefined,
                    file: choice === 'file' ? '' : undefined, root: undefined,
                  })}>
                    <option value="html">自定义内容</option><option value="file">本地文件</option><option value="named">命名路径</option>
                  </Select>
                </Field>
              </div>
              {page.named != null ? (
                <>
                  <Field label="命名路径" required><input className="input num" value={page.named} onChange={(e) => set({ named: e.target.value })} /></Field>
                  <Amount label="返回状态码" min={400} max={599} placeholder="使用命名路径的状态码" value={page.status} onChange={(status) => set({ status })} />
                </>
              ) : page.file == null ? (
                <Field label="HTML 内容" required><textarea className="input num" rows={5} spellCheck={false} value={page.html ?? ''} onChange={(e) => set({ html: e.target.value })} /></Field>
              ) : (
                <>
                  <Field label="页面根目录" required><input className="input num" placeholder="/srv/www" value={page.root ?? ''} onChange={(e) => set({ root: e.target.value })} /></Field>
                  <Field label="页面路径" required><input className="input num" placeholder="/404.html" value={page.file} onChange={(e) => set({ file: e.target.value })} /></Field>
                </>
              )}
            </>
          )}
        </Rules>
      </Disclosure>
    </>
  )
}

export function PolicyFields({ value: p, patch, local }: GroupProps<HTTPPolicy> & { local?: boolean }) {
  const { cors, auth } = p
  return (
    <div className="min-w-0 space-y-4">
      <FieldGroup title="请求与回源" className="gap-0!">
        <Disclosure title="请求头与响应头" active={!!(p.request_headers?.length || p.response_headers?.length)} hint="按顺序覆盖、追加或移除标头。Host 仅允许覆盖。配置会在管理端回显，请勿填写密钥或固定令牌。">
          <p className="text-xs leading-5 text-ink-2">{variableHelp}</p>
          <p className="text-xs leading-5 text-ink-2">清除回源请求头时，选择「移除」并只填名称（例如 X-Origin-Verify）。防护规则仍可校验原始请求，回源时会移除该名称的所有值。</p>
          <Headers label="回源请求头" value={p.request_headers} onChange={(request_headers) => patch({ request_headers })} />
          <Headers label="响应头" value={p.response_headers} onChange={(response_headers) => patch({ response_headers })} />
        </Disclosure>
        <Disclosure title="路径重写与跳转" active={!!p.rewrites?.length} hint="按顺序匹配正则，可限定请求方法、参数等条件。">
          <Rewrites value={p} patch={patch} />
        </Disclosure>
        <Disclosure title="超时、缓冲与限速" active={!!p.proxy && (p.proxy.retries != null || Object.values(p.proxy).some(Boolean))} hint="控制回源重试、上传体积、流式响应与下载速度。除重试次数外，数值为 0 时使用默认设置。">
          <ProxyFields value={p.proxy ?? {}} patch={(o) => patch({ proxy: { ...p.proxy, ...o } })} />
        </Disclosure>
        <Disclosure title="跨域访问（CORS）" active={!!cors} hint="统一处理预检请求，覆盖上游返回的跨域标头。">
          <Switch showLabel label="配置跨域策略" checked={!!cors} onChange={(v) => patch({ cors: v ? { origins: [] } : undefined })} />
          {cors && (
            <>
              <Tokens multiline label="允许来源" hint="每行一个来源，包含协议和可选端口。携带凭据时不能填写 *。" placeholder="https://www.example.com"
                value={cors.origins} onChange={(origins) => patch({ cors: { ...cors, origins } })} />
              <Switch showLabel label="允许携带凭据" checked={!!cors.credentials} onChange={(credentials) => patch({ cors: { ...cors, credentials } })} />
              <div className="grid gap-3 sm:grid-cols-2">
                <Tokens label="允许方法" placeholder="GET HEAD POST OPTIONS" value={cors.methods} onChange={(methods) => patch({ cors: { ...cors, methods } })} />
                <Amount label="预检有效期（秒）" value={cors.max_age} max={86400} onChange={(max_age) => patch({ cors: { ...cors, max_age } })} />
              </div>
              <Tokens label="允许请求头" placeholder="Content-Type Authorization" value={cors.headers} onChange={(headers) => patch({ cors: { ...cors, headers } })} />
              <Tokens label="可读取的响应头" placeholder="X-Request-ID" value={cors.expose} onChange={(expose) => patch({ cors: { ...cors, expose } })} />
            </>
          )}
        </Disclosure>
        <Disclosure title="外部认证" active={!!auth} hint="转发认证信息到可信服务，认证成功后再处理原请求。">
          <Switch showLabel label="启用认证子请求" checked={!!auth} onChange={(v) => patch({ auth: v ? { url: '' } : undefined })} />
          {auth && (
            <>
              <Field label="认证地址" required hint="固定 HTTP(S) 地址。会发送访客的 Authorization 和 Cookie，请仅使用可信服务。">
                <input className="input num" type="url" value={auth.url} placeholder="https://auth.example.com/verify" onChange={(e) => patch({ auth: { ...auth, url: e.target.value } })} />
              </Field>
              <Amount label="认证超时（秒）" max={60} placeholder="默认 5" value={auth.timeout_sec} onChange={(timeout_sec) => patch({ auth: { ...auth, timeout_sec } })} />
              <Tokens label="从认证响应复制到上游的请求头" placeholder="X-User X-Role" value={auth.copy_headers} onChange={(copy_headers) => patch({ auth: { ...auth, copy_headers } })} />
            </>
          )}
        </Disclosure>
      </FieldGroup>
      <FieldGroup title="响应与缓存" className="gap-0!">
        {local && <Switch showLabel label="关闭此路径的访问日志" checked={!!p.access_log_off} onChange={(access_log_off) => patch({ access_log_off })} />}
        <ResponseFields value={p} patch={patch} local={local} />
      </FieldGroup>
    </div>
  )
}

function Maps({ value, patch }: GroupProps<WebConfig>) {
  return (
    <Rules<VariableMap> label="变量映射" max={32} value={value.maps} onChange={(maps) => patch({ maps })} initial={{ name: '', source: '$host', cases: [] }}>
      {(m, set) => (
        <>
          <div className="grid gap-3 sm:grid-cols-2">
            <Field label="变量名" required hint="小写字母开头，不含 $。">
              <input className="input num" placeholder="channel" value={m.name} onChange={(e) => set({ name: e.target.value })} />
            </Field>
            <Field label="来源模板" required>
              <input className="input num" value={m.source} onChange={(e) => set({ source: e.target.value })} />
            </Field>
          </div>
          <Field label="默认值"><input className="input num" value={m.default ?? ''} onChange={(e) => set({ default: e.target.value })} /></Field>
          <Rules<VariableMap['cases'][number]> label="映射项" max={128} value={m.cases} onChange={(cases) => set({ cases })} initial={{ match: '', value: '' }}>
            {(c, update) => (
              <>
                <div className="grid gap-2 sm:grid-cols-2">
                  <Field label="匹配内容"><input className="input num" value={c.match} onChange={(e) => update({ match: e.target.value })} /></Field>
                  <Field label="输出值"><input className="input num" value={c.value} onChange={(e) => update({ value: e.target.value })} /></Field>
                </div>
                <div className="flex flex-wrap gap-3">
                  <Switch showLabel label="使用正则" checked={!!c.regex} onChange={(regex) => update({ regex })} />
                  <Switch showLabel label="忽略大小写" checked={!!c.ignore_case} onChange={(ignore_case) => update({ ignore_case })} />
                </div>
              </>
            )}
          </Rules>
        </>
      )}
    </Rules>
  )
}

function Modules({ value, patch }: GroupProps<WebConfig>) {
  const q = useQuery<{ items: string[] }>('/sites/modules')
  const modules = value.modules ?? []
  const labels: Record<string, string> = { request_id: '注入请求 ID', deny_trace: '拒绝 TRACE 请求' }
  return (
    <div className="space-y-2">
      {q.error && <p role="alert" className="text-sm text-danger-text">{q.error}</p>}
      {Array.from(new Set([...modules, ...q.data?.items ?? []]), (name) => (
        <div key={name}>
          <Switch label={(labels[name] ?? '扩展模块') + ' · ' + name} showLabel checked={modules.includes(name)}
            onChange={(v) => patch({ modules: v ? [...modules, name] : modules.filter((n) => n !== name) })} />
        </div>
      ))}
    </div>
  )
}

export function WebFields({ value, patch, error }: GroupProps<WebConfig> & { error?: string }) {
  const log = value.access_log
  const ip = value.real_ip
  return (
    <>
      {error && <p className="text-sm text-danger-text" tabIndex={-1} aria-invalid role="alert">{error}</p>}
      <PolicyFields value={value} patch={patch} />
      {value.default_proxy && <Disclosure title="默认上游专用设置" active hint="保留原根路径的请求头和回源参数。单独分流的业务路径不继承这些设置。">
        <PolicyFields local value={value.default_proxy} patch={(change) => patch({ default_proxy: { ...value.default_proxy, ...change } })} />
      </Disclosure>}
      <FieldGroup title="日志与扩展" className="gap-0!">
        <Disclosure title="站点真实 IP" active={!!ip} hint="默认使用全局设置。覆盖后，只接受本站可信代理发送的地址。">
          <Switch showLabel label="覆盖全局设置" checked={!!ip} onChange={(on) => patch({ real_ip: on ? { header: 'X-Real-IP', trusted_proxies: [] } : undefined })} />
          {ip && <>
            <Field label="真实 IP 请求头" required><input className="input num" value={ip.header} onChange={(e) => patch({ real_ip: { ...ip, header: e.target.value } })} /></Field>
            <Tokens multiline label="可信代理 CIDR" hint="每行一个地址段，例如 192.0.2.10/32。留空仅使用直连地址。" value={ip.trusted_proxies ?? []}
              onChange={(trusted_proxies) => patch({ real_ip: { ...ip, trusted_proxies } })} />
            <Switch showLabel label="从右向左递归查找首个非可信地址" checked={!!ip.recursive} onChange={(recursive) => patch({ real_ip: { ...ip, recursive } })} />
          </>}
        </Disclosure>
        <Disclosure title="访问日志" active={!!log} hint="按站点记录请求、状态码、流量、耗时和回源结果。开启后可在运行详情中查询。">
          <Switch showLabel label="记录访问日志" checked={!!log} onChange={(v) => patch({ access_log: v ? {} : undefined })} />
          {log && (
            <>
              <div className="grid gap-3 sm:grid-cols-3">
                <Amount label="每份大小（MiB）" max={1024} placeholder="默认 32" value={log.rotate_mb} onChange={(rotate_mb) => patch({ access_log: { ...log, rotate_mb } })} />
                <Amount label="保留天数" max={365} placeholder="默认 7" value={log.keep_days} onChange={(keep_days) => patch({ access_log: { ...log, keep_days } })} />
                <Amount label="最多保留份数" max={100} placeholder="默认 14" value={log.keep_files} onChange={(keep_files) => patch({ access_log: { ...log, keep_files } })} />
              </div>
              <Field label="自定义日志格式" hint="留空仅记录 JSON。使用 $remote_addr 记录 IP，$http_user_agent 记录 UA。$uri 只记录路径，$request_uri 包含查询参数。">
                <input className="input num" placeholder={'$remote_addr "$request" $status $body_bytes_sent $request_time'} value={log.format ?? ''} onChange={(e) => patch({ access_log: { ...log, format: e.target.value } })} />
              </Field>
              {log.format && <Switch showLabel label="结构化日志也省略模板未使用的访客 IP、查询参数和用户代理" checked={!!log.limit_client_fields} onChange={(limit_client_fields) => patch({ access_log: { ...log, limit_client_fields } })} />}
              <Switch showLabel label="同时输出到标准输出" checked={!!log.stdout} onChange={(stdout) => patch({ access_log: { ...log, stdout } })} />
            </>
          )}
        </Disclosure>
        <Disclosure title="变量映射（map）" active={!!value.maps?.length} hint="按顺序从请求生成变量，可在条件、重写、标头和缓存键中引用。">
          <p className="text-xs text-ink-2">{variableHelp}</p>
          <Maps value={value} patch={patch} />
        </Disclosure>
        <Disclosure title="扩展模块" active={!!value.modules?.length} hint="仅可启用当前版本内置或编译时注册的模块。按启用顺序执行。">
          <Modules value={value} patch={patch} />
        </Disclosure>
      </FieldGroup>
    </>
  )
}

export function GatewayTLSFields({ value: w, patch, tls, forceHTTPS, inspect, error, panelRedirect }: GroupProps<WebConfig> & {
  tls: boolean; forceHTTPS: boolean; inspect: boolean; error?: string; panelRedirect?: boolean
}) {
  const origin = w.origin_tls ?? {}
  const set = (delta: Partial<typeof origin>) => patch({ origin_tls: { ...origin, ...delta } })
  return (
    <FieldGroup title="协议与双向认证" className="gap-1!">
      <Switch label="兼容宝塔 Nginx" showLabel checked={!!w.baota_compat} onChange={(baota_compat) => patch({ baota_compat, baota_redirect_first: undefined })} />
      <p className="text-xs text-ink-3">仅对本站生效。按宝塔模板转发来源端口和协议，允许显式配置的 /.well-known/ 目录提供验证文件。HTTPS 端口收到同域明文请求时会跳转到 HTTPS。</p>
      {w.panel_http && <div className="my-2 rounded-lg bg-subtle p-3 text-sm">
        <p className="font-medium">HTTP 80 与 HTTPS 443 已合并</p>
        <p className="num mt-1 break-all text-xs text-ink-2">HTTP 80 · {w.panel_http.addresses.join('、')}</p>
        <p className="mt-1 text-xs leading-5 text-ink-2">{w.panel_http.redirect_root
          ? '普通 HTTP 请求优先 301 跳转。保留验证目录和已配置的 OAuth 发现路径。'
          : 'HTTP 与 HTTPS 共用业务路径和默认上游。HTTP 入口可直接提供内容。'} 停用站点将同时停止两个入口。</p>
      </div>}
      {(w.baota_compat || w.panel_guard) && <>
        <Switch label="WAF 敏感文件与目录保护" showLabel checked={!!w.panel_guard} onChange={(panel_guard) => patch({ panel_guard })} />
        <p className="text-xs text-ink-3">按宝塔正则顺序检查验证目录的危险后缀、敏感文件和开发目录。精确路径和优先前缀仍先匹配。</p>
      </>}
      {w.baota_compat && (panelRedirect || w.baota_redirect_first) && <>
        <Switch label="在防护检查前跳转到 HTTPS" showLabel checked={!!w.baota_redirect_first}
          onChange={(baota_redirect_first) => patch({ baota_redirect_first })} />
        <p className="text-xs text-ink-3">仅对本站 HTTP 80 的同域 301 生效。普通请求先跳转，不回源。/.well-known/ 和 HTTPS 请求仍执行防护检查。</p>
        {!panelRedirect && <p role="alert" className="text-xs text-danger-text">请关闭跳转优先，或恢复 HTTP 80 和 ^~ / 的同域 301 规则。</p>}
      </>}
      {tls && !w.baota_compat && <Switch label="兼容 Nginx 497 同域 HTTPS 跳转" showLabel checked={!!w.redirect_497} onChange={(redirect_497) => patch({ redirect_497 })} />}
      <Switch label="启用 HTTP/2 与明文 h2c" showLabel checked={!!w.http2 || inspect} disabled={inspect} onChange={(http2) => patch({ http2 })} />
      {inspect && <p className="text-xs text-ink-3">WebSocket / gRPC 深度检测已开启，自动启用 HTTP/2。</p>}
      {forceHTTPS && <RedirectCode value={w.redirect_code || 301} onChange={(redirect_code) => patch({ redirect_code })} />}
      {(tls && forceHTTPS || !!w.redirect_port) && (
        <Amount label="额外的 HTTP 跳转监听端口" max={65535} value={w.redirect_port} placeholder="留空不额外监听"
          hint="仅用于已开启强制跳转的 HTTPS 站点，例如在 80 端口接收请求并跳转到 443。" onChange={(redirect_port) => patch({ redirect_port })} />
      )}
      {error && <p role="alert" tabIndex={-1} aria-invalid className="mt-1 text-sm text-danger-text">{error}</p>}
      {(tls || !!w.client_ca_pem) && (
        <Disclosure title="访客证书验证" active={!!w.client_ca_pem} hint="填写客户端 CA 后，所有访客均需提供有效客户端证书。">
          <Field label="客户端 CA（PEM）" hint="留空关闭入站双向 TLS。">
            <textarea className="input num" rows={5} autoComplete="off" spellCheck={false} value={w.client_ca_pem ?? ''} onChange={(e) => patch({ client_ca_pem: e.target.value })} />
          </Field>
        </Disclosure>
      )}
      <Disclosure title="上游证书与 SNI" active={Object.values(origin).some(Boolean)} hint="适用于本站的 HTTPS 上游。可设置自定义信任链或向上游出示客户端证书。">
        <Field label="上游服务器名（SNI）">
          <input className="input num" placeholder="默认使用上游主机名" value={origin.server_name ?? ''} onChange={(e) => set({ server_name: e.target.value })} />
        </Field>
        <Field label="上游 CA（PEM）" hint="留空使用系统信任链，填写后仅信任指定的 CA。">
          <textarea className="input num" rows={4} spellCheck={false} value={origin.ca_pem ?? ''} onChange={(e) => set({ ca_pem: e.target.value })} />
        </Field>
        <Field label="回源客户端证书（PEM）">
          <textarea className="input num" rows={4} spellCheck={false} value={origin.cert_pem ?? ''} onChange={(e) => set({ cert_pem: e.target.value })} />
        </Field>
        <Field label="回源客户端私钥（PEM）" hint={origin.key_pem_set ? '已保存。留空沿用原私钥。更换证书、信任设置、部署节点或新增 HTTPS 上游时需重填。清除证书和私钥可关闭双向认证。' : '私钥保存后不再回显。'}>
          <textarea className="input num" rows={4} spellCheck={false} autoComplete="off" value={origin.key_pem ?? ''} onChange={(e) => set({ key_pem: e.target.value })} />
        </Field>
      </Disclosure>
    </FieldGroup>
  )
}

export function AppFields({ value: a, patch, addressError, rootError }: GroupProps<AppGateway> & { addressError?: string; rootError?: string }) {
  return (
    <>
      <div className="grid gap-3 sm:grid-cols-[10rem_minmax(0,1fr)]">
        <Field label="应用协议">
          <Select value={a.protocol} onValue={(choice) => patch({ protocol: choice as AppGateway['protocol'], script: undefined })}>
            <option value="fastcgi">FastCGI / PHP</option><option value="uwsgi">uWSGI</option><option value="scgi">SCGI</option>
          </Select>
        </Field>
        <Field label="应用地址" required error={addressError} hint="支持主机和端口，或 unix:/run/php/php-fpm.sock。">
          <input className="input num" placeholder="127.0.0.1:9000" value={a.address} onChange={(e) => patch({ address: e.target.value })} />
        </Field>
      </div>
      <Field label="脚本根目录" error={rootError} required={a.protocol === 'fastcgi'} hint={a.protocol === 'fastcgi' ? '墨关与 PHP-FPM 均需能够访问相同路径的 PHP 文件。' : undefined}>
        <input className="input num" placeholder="/srv/www/public" value={a.root ?? ''} onChange={(e) => patch({ root: e.target.value })} />
      </Field>
      {a.protocol === 'fastcgi' && (
        <Field label="固定 PHP 入口" hint="相对于脚本根目录。留空时按请求路径查找 .php 文件。">
          <input className="input num" placeholder="index.php" value={a.script ?? ''} onChange={(e) => patch({ script: e.target.value })} />
        </Field>
      )}
      <Rules label="应用参数" initial={{ name: '', value: '' }} value={a.params} max={64} onChange={(params) => patch({ params })}>
        {(param, set) => (
          <div className="grid gap-2 sm:grid-cols-2">
            <Field label="参数名"><input className="input num" value={param.name} placeholder="APP_ENV" onChange={(e) => set({ name: e.target.value })} /></Field>
            <Field label="参数值"><input className="input num" value={param.value} onChange={(e) => set({ value: e.target.value })} /></Field>
          </div>
        )}
      </Rules>
    </>
  )
}
