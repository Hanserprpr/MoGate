import { EarthLock, Globe, MapPin, Search, ShieldCheck } from 'lucide-react'
import { useEffect, useRef, useState } from 'react'
import { Link, useSearchParams } from 'react-router-dom'
import { Flag } from '../../components/badges'
import { confirmAction } from '../../components/Feedback'
import { GeoFields } from '../../components/ProtectionFields'
import { SaveBar } from '../../components/SaveBar'
import { useSites } from '../../components/SiteSelect'
import { Async, Badge, Button, Field, Panel, Skeleton, Switch } from '../../components/ui'
import { useAccess, WriteFields } from '../../lib/access'
import { api, errorText, qs } from '../../lib/api'
import { collect, validIpCidr } from '../../lib/form'
import { useAction, useForm, useQuery } from '../../lib/hooks'
import { countryName } from '../../lib/meta'
import { geoErrors, geoRule } from '../../lib/site'
import type { GeoLookup, GeoRuleConfig } from '../../lib/types'

const put = (rule: GeoRuleConfig) => api.put<GeoRuleConfig>('/rules/geo', rule)

export function GeoTab() {
  const q = useQuery<GeoRuleConfig>('/rules/geo')
  return (
    <Async q={q} skeleton={<Skeleton className="h-[32rem]" />}>
      {(d) => (
        <div className="grid items-start gap-4 xl:grid-cols-[minmax(0,1fr)_22rem]">
          <WriteFields><GlobalRule rule={geoRule(d)} onSaved={(next) => q.setData(() => next)} /></WriteFields>
          <div className="grid gap-4 md:grid-cols-2 xl:grid-cols-1">
            <Lookup rule={geoRule(d)} />
            <SiteRules />
          </div>
        </div>
      )}
    </Async>
  )
}

function GlobalRule({ rule, onSaved }: { rule: GeoRuleConfig; onSaved: (next: GeoRuleConfig) => void }) {
  const form = useForm<GeoRuleConfig>(rule, (f) => collect(f.enabled ? geoErrors(f) : {}))
  const { f, set } = form
  const { pending, run } = useAction()
  const [params, setParams] = useSearchParams()

  // 从大盘「封禁」跳转而来：预先选好该地区，由管理员确认后保存
  const add = useAccess().readOnly ? null : params.get('add')
  const applied = useRef(false)
  useEffect(() => {
    if (!add || applied.current) return
    applied.current = true
    if (rule.enabled && rule.mode === 'whitelist') set({ countries: rule.countries.filter((c) => c !== add) })
    else set({ enabled: true, mode: 'blacklist', countries: [...new Set([...(rule.mode === 'blacklist' ? rule.countries : []), add])] })
    setParams({ tab: 'geo' }, { replace: true })
  }, [add, rule, set, setParams])

  const mainlandOnly = async () => {
    const ok = await confirmAction({
      title: '仅允许中国大陆访问？',
      body: '港澳台、海外以及归属地未知的访问都会被拦截，内网地址不受影响。已单独设置地区策略的站点保持原样。现有的全局地区设置将被替换。',
      action: '屏蔽海外访问',
    })
    if (!ok) return
    const next: GeoRuleConfig = { enabled: true, mode: 'whitelist', countries: ['CN'], action: 'block' }
    if (await run('preset', async () => onSaved(await put(next)), '已生效，仅允许中国大陆访问')) form.reset(next)
  }

  return (
    <Panel
      title="全局地区封禁"
      icon={EarthLock}
      color="--engine-geo"
      actions={<Switch showLabel label="启用" checked={f.enabled} onChange={(enabled) => set({ enabled })} />}
    >
      <form
        ref={form.ref}
        noValidate
        className="space-y-4"
        onSubmit={(e) => {
          e.preventDefault()
          void form.submit(async (v) => onSaved(await put(v)), '地区封禁策略已保存并生效')
        }}
      >
        <div className="flex flex-wrap items-center gap-3 rounded-control border border-accent/40 bg-accent-soft px-5 py-3">
          <div className="min-w-56 flex-1">
            <p className="text-sm font-semibold">业务只面向国内用户？</p>
            <p className="text-[13px] text-ink-2">一键切换为白名单，只放行中国大陆和内网。</p>
          </div>
          <Button variant="primary" icon={ShieldCheck} loading={!!pending} onClick={mainlandOnly}>
            仅允许中国大陆访问（一键屏蔽海外）
          </Button>
        </div>
        <GeoFields value={f} errors={form.errors} onChange={set} />
        {!f.enabled && <p className="text-[13px] text-ink-2">当前未启用，以上设置保存后不会影响访问。</p>}
        <SaveBar form={form} label="保存地区策略" />
      </form>
    </Panel>
  )
}

function verdict(rule: GeoRuleConfig, code: string): { label: string; tone: 'accent' | 'danger' | 'cyber' | 'warn' | 'neutral' } {
  if (!rule.enabled) return { label: '全局策略未启用，正常放行', tone: 'neutral' }
  const listed = rule.countries.includes(code)
  const hit = rule.mode === 'whitelist' ? !listed && code !== 'LOCAL' : listed
  if (!hit) return { label: '放行', tone: 'accent' }
  return { block: { label: '拦截', tone: 'danger' as const }, challenge: { label: '人机验证', tone: 'cyber' as const }, observe: { label: '放行并记录', tone: 'warn' as const } }[rule.action]
}

function Lookup({ rule }: { rule: GeoRuleConfig }) {
  const [ip, setIp] = useState('')
  const [error, setError] = useState('')
  const [result, setResult] = useState<GeoLookup | null>(null)
  const [busy, setBusy] = useState(false)

  const lookup = async () => {
    const v = ip.trim()
    if (v.includes('/') || !validIpCidr(v)) return setError('请填写单个 IPv4 或 IPv6 地址')
    setBusy(true)
    setError('')
    try {
      setResult(await api.get<GeoLookup>(`/geo/lookup${qs({ ip: v })}`))
    } catch (e) {
      setResult(null)
      setError(errorText(e))
    } finally {
      setBusy(false)
    }
  }
  const v = result && verdict(rule, result.country)

  return (
    <Panel title="IP 归属地查询" icon={MapPin} color="--engine-geo">
      <form
        noValidate
        onSubmit={(e) => {
          e.preventDefault()
          if (!busy) void lookup()
        }}
      >
        <Field label="IP 地址" error={error}>
          <input className="input num" spellCheck={false} autoCapitalize="off" placeholder="8.8.8.8" value={ip} onChange={(e) => setIp(e.target.value)} />
        </Field>
        <Button type="submit" className="mt-3 w-full" icon={Search} loading={busy}>
          查询归属地
        </Button>
      </form>
      <div role="status">
        {result && v && (
          <dl className="mt-4 space-y-2 border-t border-line pt-3 text-[13px]">
            <div className="flex items-center gap-2">
              <dt className="sr-only">归属地</dt>
              <dd className="flex items-center gap-2 text-base font-semibold">
                <Flag code={result.country} />
                {countryName(result.country)}
              </dd>
            </div>
            <div className="flex flex-wrap items-center justify-between gap-2">
              <dt className="text-ink-2">地址</dt>
              <dd className="num break-all">{result.ip}</dd>
            </div>
            <div className="flex flex-wrap items-center justify-between gap-2">
              <dt className="text-ink-2">按已保存的全局策略</dt>
              <dd>
                <Badge tone={v.tone}>{v.label}</Badge>
              </dd>
            </div>
          </dl>
        )}
      </div>
      <p className="mt-3 text-xs text-ink-3">使用内置离线数据库，不会向外发送地址。CDN 与云服务的归属地可能与实际位置不同。</p>
    </Panel>
  )
}

/** 单独设置的站点不受全局策略约束，列出来避免误判 */
function SiteRules() {
  const sites = (useSites().data?.items ?? []).map((s) => ({ ...s, rule: geoRule(s.geo) })).filter((s) => s.rule.enabled)
  return (
    <Panel title="单独设置的站点" icon={Globe} color="--accent-cyber">
      {sites.length ? (
        <ul className="space-y-3 text-[13px]">
          {sites.map((s) => (
            <li key={s.id}>
              <p className="font-medium">{s.name}</p>
              <p className="text-ink-2">
                {s.rule.mode === 'whitelist' ? '仅放行' : '限制'} {s.rule.countries.slice(0, 5).map(countryName).join('、')}
                {s.rule.countries.length > 5 && ` 等 ${s.rule.countries.length} 个地区`}
              </p>
            </li>
          ))}
        </ul>
      ) : (
        <p className="text-[13px] text-ink-2">所有站点都使用全局策略。</p>
      )}
      <p className="mt-3 text-xs text-ink-3">
        可在
        <Link to="/sites" className="mx-1 text-accent-text underline underline-offset-2">
          站点编辑
        </Link>
        的「核心安全」中为单个站点设置。
      </p>
    </Panel>
  )
}
