import { Ban, Check, Server, ShieldPlus, Terminal } from 'lucide-react'
import { useState, type ReactNode } from 'react'
import { useAccess, WriteOnly } from '../lib/access'
import { Link } from 'react-router-dom'
import { api, qs } from '../lib/api'
import { highlight, rawRequest, toCurl } from '../lib/forensic'
import { dateTime, dec1 } from '../lib/format'
import { isLoopback } from '../lib/form'
import { statusLabel } from '../lib/timing'
import { useAction, useQuery } from '../lib/hooks'
import { attackLabel, BAN_OPTIONS, engineMeta } from '../lib/meta'
import type { AttackEventDetail, RulePreset } from '../lib/types'
import { ActionTag, EngineTag, IpTag } from './badges'
import { Dialog } from './Dialog'
import { confirmAction } from './Feedback'
import { Menu } from './Menu'
import { Badge, Bar, Button, CopyButton, cx, ErrorState, Field, SkeletonRows, tone } from './ui'

type Scope = 'rule_path' | 'ip' | 'path'

export function ForensicDrawer({ id, nodeName, onClose, onChanged }: {
  id: string
  nodeName?: string
  onClose: () => void
  onChanged?: () => void
}) {
  const { admin } = useAccess()
  const q = useQuery<AttackEventDetail>(`/events/${encodeURIComponent(id)}`)
  const { pending, run } = useAction()
  const [whitelisting, setWhitelisting] = useState(false)
  const [bannedFor, setBannedFor] = useState<string | null>(null)
  const e = q.data
  const source = e?.node_name || nodeName

  const ban = async (seconds: number, label: string) => {
    if (!e || pending || isLoopback(e.client_ip)) return
    const confirmed = await confirmAction({
      title: '确认封禁 IP？',
      body: `在所有站点封禁 ${e.client_ip}（${label}）。共用该出口的其他访客也将被拦截。`,
      action: '确认封禁',
      danger: true,
    })
    if (!confirmed) return
    const ok = await run(
      'ban',
      () => api.post(`/events/${encodeURIComponent(id)}/ban-ip`, { duration_seconds: seconds, confirm_permanent: seconds === 0, reason: `攻击日志封禁：${attackLabel(e.attack_type)}` }),
      `已封禁 ${e.client_ip}（${label}）`,
    )
    if (ok) {
      setBannedFor(label)
      onChanged?.()
    }
  }

  return (
    <Dialog
      placement="right"
      width="46rem"
      onClose={onClose}
      title={e ? `${attackLabel(e.attack_type)}：${e.client_ip}` : '报文详情'}
      subtitle={e && <span className="num text-xs">{dateTime(e.timestamp)}</span>}
      toolbar={
        e && (
          <div className="flex flex-wrap items-center gap-2">
            <div className="mr-auto flex min-w-0 flex-wrap items-center gap-2 max-sm:w-full">
              <ActionTag action={e.action} />
              <span className="min-w-0 text-[13px] text-ink-2 [overflow-wrap:anywhere]">{e.site_name || '未关联站点'}</span>
              {source && <Badge icon={Server}><span className="max-w-36 truncate" title={source}><span className="sr-only">来源节点 </span>{source}</span></Badge>}
            </div>
            {e.engine !== 'botmonitor' && e.site_id && <Link className="text-[13px] text-accent-text hover:underline" to={'/access-logs' + qs({site_id:e.site_id, node_id:e.node_id || 'local', event_id:e.id})}>关联访问日志</Link>}
            {e.engine !== 'botmonitor' && <WriteOnly>
              <Button icon={ShieldPlus} disabled={!!pending} onClick={() => setWhitelisting(true)}>
                一键加白
              </Button>
              {isLoopback(e.client_ip) ? <Badge>本机回环，不可封禁</Badge> : <Menu
                heading="选择封禁时长"
                items={BAN_OPTIONS.filter((o) => o.seconds || admin).map((o) => ({ label: o.label, onSelect: () => ban(o.seconds, o.label) }))}
                trigger={(p) => (
                  <Button variant="danger" icon={bannedFor ? Check : Ban} loading={pending === 'ban'} {...p}>
                    {bannedFor ? `已封禁 ${bannedFor}` : '一键封禁 IP'}
                  </Button>
                )}
              />}
            </WriteOnly>}
          </div>
        )
      }
    >
      {e ? <Report e={e} /> : q.error ? <ErrorState message={q.error} onRetry={q.reload} /> : <SkeletonRows rows={8} />}
      {whitelisting && e && (
        <WhitelistModal
          e={e}
          onClose={() => setWhitelisting(false)}
          onDone={() => {
            setWhitelisting(false)
            onChanged?.()
          }}
        />
      )}
    </Dialog>
  )
}

function Fact({ label, children, wide }: { label: string; children: ReactNode; wide?: boolean }) {
  return (
    <div className={cx('min-w-0', wide && 'col-span-full')}>
      <dt className="mb-1 text-xs text-ink-2">{label}</dt>
      <dd className="text-sm [overflow-wrap:anywhere] [&>span]:max-w-full [&>span]:flex-wrap [&>span]:whitespace-normal">{children}</dd>
    </div>
  )
}

function Report({ e }: { e: AttackEventDetail }) {
  const raw = rawRequest(e)
  const possibleFingerprint = e.engine === 'coraza' && e.rule_id === '942100' && /^[A-Za-z0-9&|!?()+\-:]{1,5}$/.test(e.matched_payload ?? '')
  const redacted = e.matched_payload === '[redacted]'
  const { segments, found } = highlight(raw, possibleFingerprint ? '' : e.matched_payload ?? '')
  const observation = e.engine === 'botmonitor'
  const semantic = e.engine === 'semantic'
  const showScore = e.engine === 'openappsec' || e.ml_score > 0
  return (
    <div className="space-y-5">
      <section aria-label="引擎判定">
        <dl className="card grid grid-cols-2 gap-4 p-4 sm:grid-cols-4" style={tone(engineMeta(e.engine).color)}>
          <Fact label={observation ? '观察范围' : '请求目标'} wide>
            <span className="num text-[13px]"><strong className="text-cyber-text">{e.method}</strong> {e.host}{e.uri}</span>
          </Fact>
          <Fact label="命中引擎">
            <EngineTag engine={e.engine} full />
          </Fact>
          <Fact label="规则 ID">
            <span className="num">{e.rule_id || '—'}</span>
          </Fact>
          <Fact label="状态码">
            <span className="num">{e.status_code || '—'}</span> {statusLabel(e.status_code)}
          </Fact>
          <Fact label="处理耗时">
            <span className="num">{dec1(e.latency_ms)} ms</span>
          </Fact>
          <Fact label="规则描述" wide>
            {e.rule_msg || '该引擎未提供描述'}
          </Fact>
          {showScore && (
            <Fact label={observation ? '行为风险分' : semantic ? '语义置信分' : 'ML 置信度'} wide>
              <span className="flex items-center gap-3">
                <span className="flex-1">
                  <Bar ratio={e.ml_score} color={semantic ? '--engine-semantic' : '--engine-openappsec'} />
                </span>
                <span className="num">{observation ? Math.round(e.ml_score * 100) + ' / 100' : dec1(e.ml_score * 100) + '%'}</span>
              </span>
            </Fact>
          )}
          <Fact label="来源" wide>
            <IpTag ip={e.client_ip} country={e.country} />
          </Fact>
          <Fact label="User-Agent" wide>
            <span className="num text-[13px]">{e.user_agent || '—'}</span>
          </Fact>
          <Fingerprints key={e.id} event={e} />
          {e.matched_payload && (
            <Fact label={possibleFingerprint ? '检测结果' : '命中载荷'} wide>
              {possibleFingerprint && <p className="text-xs text-ink-2">此值可能是检测器生成的指纹，无法据此定位原文。</p>}
              {redacted ? (
                <p className="text-ink-2">载荷已脱敏。报文中的脱敏标记不代表命中位置。</p>
              ) : (
                <code className="num mt-1 block rounded-control border border-danger/25 bg-danger-soft px-2.5 py-1.5 text-[13px] text-danger-text">{e.matched_payload}</code>
              )}
            </Fact>
          )}
        </dl>
      </section>

      {observation ? (
        <p className="text-sm text-ink-2">仅记录行为摘要。共享出口可能包含多位访客，风险分不代表已确认的爬虫。此事件未采集原始报文。</p>
      ) : <section aria-labelledby="raw-title" className="overflow-hidden rounded-card border border-line">
        <header className="flex flex-wrap items-center gap-2 border-b border-line bg-surface px-4 py-2">
          <h3 id="raw-title" className="mr-auto flex items-center gap-2 text-[13px] font-semibold max-sm:w-full">
            <Terminal size={14} className="text-ink-2" aria-hidden />
            原始 HTTP 请求
          </h3>
          <CopyButton label="复制报文" what="原始报文" text={raw} />
          <CopyButton label="复制 cURL" what=" cURL 命令" text={toCurl(e)} />
        </header>
        <pre
          tabIndex={0}
          aria-label="原始 HTTP 请求报文"
          className="num max-h-[28rem] overflow-auto bg-code p-4 text-[12.5px] leading-relaxed break-all whitespace-pre-wrap -outline-offset-2"
        >
          {segments.map((s, i) =>
            s.hit ? (
              <mark key={i} className="rounded-[3px] bg-(--danger-solid) box-decoration-clone px-1 text-(--on-danger)">
                {s.text}
              </mark>
            ) : (
              s.text
            ),
          )}
        </pre>
        {e.matched_payload && !redacted && !possibleFingerprint && !found && (
          <p className="border-t border-line px-3 py-2 text-xs text-ink-2">载荷在引擎内经过解码或拼接，无法在报文中逐字定位，请对照上方「命中载荷」。</p>
        )}
      </section>}
    </div>
  )
}

function Fingerprints({ event }: { event: AttackEventDetail }) {
  const { pending, run } = useAction()
  const [created, setCreated] = useState(false)
  const ja3 = event.ja3_hash?.trim()
  const block = async () => {
    if (!ja3 || !event.site_id) return
    const confirmed = await confirmAction({
      title: '按 JA3 拦截？',
      body: `将在「${event.site_name || event.site_id}」创建拦截规则。使用相同 TLS 指纹的其他客户端也可能被拦截。`,
      action: '创建拦截规则',
      danger: true,
    })
    if (
      confirmed &&
      (await run(
        'ja3',
        () =>
          api.post('/rules/custom', {
            name: `拦截 JA3 ${ja3}`,
            enabled: true,
            priority: 100,
            site_id: event.site_id,
            logic: 'AND',
            conditions: [{ field: 'ja3', operator: 'eq', key: '', value: ja3 }],
            action: 'block',
            status_code: 403,
          }),
        '已创建 JA3 拦截规则',
      ))
    )
      setCreated(true)
  }
  const values: [string, string | undefined][] = [
    ['JA3', ja3],
    ['JA4', event.ja4],
    ['自动化客户端', event.bot_fingerprint],
  ]
  return values.map(([label, value]) =>
    value ? (
      <Fact key={label} label={label} wide>
        <div className="mt-1 flex flex-wrap items-center gap-2">
          <span className="num min-w-0 rounded-md bg-subtle px-2 py-1 text-xs text-ink-2">{value}</span>
          <CopyButton label={`复制${label}`} what={label} text={value} />
          {label === 'JA3' &&
            (created ? (
              <Badge tone="accent">已创建拦截规则</Badge>
            ) : (
              <WriteOnly>
                <Button small disabled={!event.site_id} title={!event.site_id ? '未关联站点，请在自定义规则中选择范围' : undefined} loading={!!pending} onClick={block}>
                  按 JA3 拦截
                </Button>
              </WriteOnly>
            ))}
        </div>
      </Fact>
    ) : null,
  )
}

function WhitelistModal({ e, onClose, onDone }: { e: AttackEventDetail; onClose: () => void; onDone: () => void }) {
  const path = (e.uri ?? '').split('?')[0]
  const suggestions = [
    { id: 'wordpress', title: ' WordPress 防误报预设', match: /\/wp-(admin|json)\//i.test(path) },
    { id: 'rich_text_editor', title: '富文本防误报预设', match: /^941/.test(e.rule_id) && /(?:^|[\/_.-])(?:editor|posts?|preview|articles?|markdown)(?:[\/_.-]|$)/i.test(path) },
  ].filter((item) => item.match)
  const presets = useQuery<{ items: RulePreset[] | null }>(suggestions.length ? '/rules/presets' : null)
  const scopes: { value: Scope; label: string; hint: string }[] = [
    { value: 'rule_path', label: '仅此规则在此路径', hint: `规则 ${e.rule_id || '—'} 不再检查 ${path}，影响最小` },
    { value: 'path', label: '整个路径', hint: `${path} 跳过全部检测规则` },
    { value: 'ip', label: '来源 IP', hint: `所有站点将直接放行来自 ${e.client_ip} 的请求` },
  ]
  const [scope, setScope] = useState<Scope>(e.rule_id ? 'rule_path' : 'path')
  const [note, setNote] = useState('误报加白')
  const { pending, run } = useAction()

  const enablePreset = async (preset: RulePreset, title: string) => {
    const ok = await confirmAction({
      title: `启用${title}？`,
      body: `${e.site_id ? '站点「' + (e.site_name || e.site_id) + '」' : '此事件未关联站点，所有站点'}将在 ${preset.paths?.join('、')} 下排除规则 ${preset.excluded_rules?.join('、')}。其他规则仍会检测。`,
      action: '启用预设',
    })
    if (ok && await run(preset.id, () => api.put(`/rules/presets/${preset.id}`, { enabled: true, site_id: e.site_id || '' }), `已启用${title}`)) onDone()
  }

  const submit = async () => {
    const ok = await run(
      'wl',
      () => api.post<{ message?: string } | null>(`/events/${encodeURIComponent(e.id)}/whitelist`, { scope, note: note.trim() }),
      (r) => r?.message || '已加白，立即生效',
    )
    if (ok) onDone()
  }

  return (
    <Dialog
      title="一键加白"
      subtitle={scope === 'ip' ? '来源 IP 加白对所有站点生效' : `路径加白仅作用于站点「${e.site_name || e.site_id || '未关联站点'}」`}
      width="30rem"
      onClose={() => !pending && onClose()}
      footer={
        <>
          <Button disabled={!!pending} onClick={onClose}>取消</Button>
          <Button variant="primary" disabled={!!pending} loading={pending === 'wl'} onClick={submit}>
            加入白名单
          </Button>
        </>
      }
    >
      {suggestions.map(({ id, title }) => {
        const preset = presets.data?.items?.find((p) => p.id === id)
        const elsewhere = preset?.enabled && preset.site_id && preset.site_id !== e.site_id
        const matches = preset?.excluded_rules?.includes(e.rule_id) && preset.paths?.some((p) => path === p.replace(/\/$/, '') || (p.endsWith('/') && path.startsWith(p)))
        return (
          <div key={id} className="mb-3 rounded-control border border-accent bg-accent-soft px-3 py-2">
            <button
              type="button"
              className="flex items-center gap-2 text-left font-medium text-accent-text enabled:hover:underline"
              disabled={!preset || !!preset.enabled || !!pending}
              onClick={() => preset && enablePreset(preset, title)}
            >
              <ShieldPlus size={16} className="shrink-0" aria-hidden />
              {preset?.enabled ? `${title}已启用` : `启用${title}（推荐）`}
            </button>
            <p className="mt-1 text-[13px] text-ink-2">
              {presets.error ? <button type="button" className="underline" onClick={presets.reload}>预设加载失败，点击重试</button>
                : elsewhere ? '此预设已用于其他站点，可在防护策略中调整范围。'
                : !preset ? (presets.loading ? '正在查询预设…' : '当前服务未提供此预设。')
                : matches ? '仅排除预设路径上的部分规则，其余检测保持开启。'
                : '预设未覆盖本次路径或规则。仅处理本次误报时，请选下方的规则与路径。'}
            </p>
          </div>
        )
      })}
      <fieldset className="space-y-2">
        <legend className="mb-1 text-[13px] font-medium text-ink-2">加白范围</legend>
        {scopes.map((s) => (
          <label
            key={s.value}
            className={cx(
              'flex items-start gap-2.5 rounded-control border px-3 py-2',
              s.value === 'rule_path' && !e.rule_id ? 'cursor-not-allowed opacity-55' : 'cursor-pointer',
              scope === s.value ? 'border-accent bg-accent-soft' : 'border-line-strong',
            )}
          >
            <input
              type="radio"
              name="scope"
              className="mt-1 size-4 accent-(--accent-primary)"
              checked={scope === s.value}
              disabled={s.value === 'rule_path' && !e.rule_id}
              onChange={() => setScope(s.value)}
            />
            <span className="min-w-0">
              <span className="block font-medium">{s.label}{s.value === 'rule_path' && e.rule_id && <span className="ml-2 text-xs text-accent-text">推荐</span>}</span>
              <span className="block text-[13px] text-ink-2 [overflow-wrap:anywhere]">{s.hint}</span>
            </span>
          </label>
        ))}
      </fieldset>
      <Field label="备注" className="mt-4">
        <input className="input" value={note} maxLength={200} onChange={(ev) => setNote(ev.target.value)} />
      </Field>
    </Dialog>
  )
}
