import { CircleAlert, Waypoints } from 'lucide-react'
import { SaveBar } from '../../components/SaveBar'
import { Badge, Button, Field, Panel, Segmented } from '../../components/ui'
import { api } from '../../lib/api'
import { collect, validIpCidr } from '../../lib/form'
import { useForm } from '../../lib/hooks'
import type { FullSettings } from '../../lib/site'
import type { RealIPMode, Settings } from '../../lib/types'

const MODES: Record<RealIPMode, { label: string; hint: string }> = {
  direct: { label: '直连 RemoteAddr', hint: '使用与 WAF 建立连接的地址。访客直接访问 WAF、前面没有 CDN 或反向代理时选择。' },
  xff: { label: 'X-Forwarded-For', hint: '从右向左跳过可信代理，取第一个不可信的地址。适用于 Nginx、负载均衡等多层代理。' },
  header: { label: '自定义头', hint: '读取 CDN 写入的专用请求头，其中必须只有一个 IP 地址。' },
}
const MODE_KEYS: RealIPMode[] = ['direct', 'xff', 'header']
const HEADERS = ['X-Forwarded-For', 'X-Real-IP', 'CF-Connecting-IP']
const PRESETS: [string, string[]][] = [
  ['本机', ['127.0.0.1/32', '::1/128']],
  ['内网地址段', ['10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16', 'fc00::/7']],
]

const parse = (text: string) => [...new Set(text.split(/[\s,，;；]+/).filter(Boolean))]

export function RealIP({ settings, onSaved }: { settings: FullSettings; onSaved: (next: Settings) => void }) {
  const { real_ip_mode, real_ip_header, trusted_proxies } = settings
  const form = useForm({ mode: real_ip_mode, header: real_ip_header, proxies: trusted_proxies.join('\n') }, (f) => {
    const bad = parse(f.proxies).find((v) => !validIpCidr(v, true))
    return collect({
      header: f.mode === 'header' && !/^[\w!#$%&'*+.^`|~-]+$/.test(f.header.trim()) && '请填写有效的请求头名称，例如 CF-Connecting-IP',
      proxies: bad && `「${bad}」不是有效的 CIDR，单个地址请写成 1.2.3.4/32`,
    })
  })
  const { f, set, errors } = form
  const list = parse(f.proxies)
  const proxied = f.mode !== 'direct'
  const warning = !proxied
    ? ''
    : !list.length
      ? '没有可信代理时，请求头不会被采用，仍会使用直连地址。'
      : list.some((v) => /\/0+$/.test(v))
        ? '当前信任所有来源，任何人都能伪造请求头冒充其他 IP，绕过封禁和限流。请只填写 CDN 或代理的地址段。'
        : ''

  return (
    <Panel
      title="真实客户端 IP 与可信代理"
      icon={Waypoints}
      color="--accent-cyber"
      actions={<Badge tone={real_ip_mode === 'direct' ? 'neutral' : 'accent'}>{real_ip_mode === 'header' ? real_ip_header : MODES[real_ip_mode].label}</Badge>}
    >
      <form
        ref={form.ref}
        noValidate
        className="space-y-4"
        onSubmit={(e) => {
          e.preventDefault()
          void form.submit(async (v) => {
            const header = v.header.trim()
            // 未使用自定义头时不改动已保存的名称，避免提交无效内容
            onSaved(await api.put<Settings>('/system/settings', { real_ip_mode: v.mode, ...(v.mode === 'header' && { real_ip_header: header }), trusted_proxies: parse(v.proxies) }))
          }, '真实 IP 设置已保存并生效')
        }}
      >
        <p className="text-[13px] text-ink-2">网站经过 CDN 或反向代理时，需要从请求头还原访客 IP，否则封禁、限流和地区策略会作用在代理节点上。</p>
        <div className="@container">
          <p className="mb-1 text-[13px] font-medium text-ink-2">客户端 IP 来源</p>
          <Segmented<RealIPMode>
            className="@max-[22rem]:flex @max-[22rem]:flex-col"
            label="客户端 IP 来源"
            value={f.mode}
            options={MODE_KEYS.map((value) => ({ value, label: MODES[value].label }))}
            onChange={(mode) => set({ mode })}
          />
          <p className="mt-1.5 text-xs text-ink-2">{MODES[f.mode].hint}</p>
        </div>
        {f.mode === 'header' && (
          <div>
            <Field label="请求头名称" required error={errors.header}>
              <input className="input num" spellCheck={false} autoCapitalize="off" placeholder="CF-Connecting-IP" value={f.header} onChange={(e) => set({ header: e.target.value })} />
            </Field>
            <div className="mt-2 flex flex-wrap gap-2">
              {HEADERS.map((h) => (
                <Button key={h} small aria-pressed={f.header === h} onClick={() => set({ header: h })}>
                  {h}
                </Button>
              ))}
            </div>
          </div>
        )}
        <div>
          <Field label={`可信代理（${list.length} 个地址段）`} error={errors.proxies} hint="每行一个 CIDR。只有直接连接 WAF 的地址在此列表中，才会采用请求头中的 IP。">
            <textarea className="input num" rows={4} spellCheck={false} placeholder={'127.0.0.1/32\n10.0.0.0/8'} value={f.proxies} onChange={(e) => set({ proxies: e.target.value })} />
          </Field>
          <div className="mt-2 flex flex-wrap items-center gap-2 text-xs text-ink-2">
            快速加入
            {PRESETS.map(([label, cidrs]) => (
              <Button key={label} small title={cidrs.join('\n')} disabled={cidrs.every((c) => list.includes(c))} onClick={() => set({ proxies: [...new Set([...list, ...cidrs])].join('\n') })}>
                {label}
              </Button>
            ))}
          </div>
        </div>
        {warning && (
          <p role="status" className="flex items-start gap-2 text-[13px] text-warn-text">
            <CircleAlert size={15} className="mt-0.5 shrink-0" aria-hidden />
            {warning}
          </p>
        )}
        <SaveBar form={form} label="保存 IP 设置" />
      </form>
    </Panel>
  )
}
