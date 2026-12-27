import { useSites } from './SiteSelect'
import { RotateCcw, ShieldAlert } from 'lucide-react'
import { useState } from 'react'
import { api } from '../lib/api'
import { dateTime } from '../lib/format'
import { useAction, useQuery } from '../lib/hooks'
import type { Site } from '../lib/types'
import { Dialog } from './Dialog'
import { Async, Button, cx, Segmented, Switch } from './ui'

interface Options {
  enable_challenge: boolean
  challenge_mode: 'pow' | 'captcha'
  tighten_cc: boolean
  cc_max_requests: number
  cc_window_seconds: number
  cn_only: boolean
  enable_waiting_room: boolean
}

interface Status {
  active: boolean
  activated_at: string
  activated_by: string
  site_ids: string[]
  options: Options
}

const modes = [
  { value: 'pow', label: 'PoW' },
  { value: 'captcha', label: 'SVG 验证码' },
] as const

export function EmergencyControl() {
  const [open, setOpen] = useState(false)
  const status = useQuery<Status>('/emergency/status', { interval: 30_000 })
  const active = status.data?.active
  const label = active ? '紧急防护生效中 · 恢复' : '紧急防护'
  return (
    <>
      <Button
        icon={ShieldAlert}
        aria-label={label}
        title={status.error ? '防护状态更新失败，点击重试' : label}
        className={cx('max-sm:px-3', active && 'rounded-full! border-danger/40! bg-danger-soft! text-danger-text! hover:underline')}
        onClick={() => {
          void status.reload()
          setOpen(true)
        }}
      >
        <span className="max-sm:sr-only">{label}</span>
        {active && <span className="sm:hidden">恢复</span>}
      </Button>
      {open && <EmergencyModal status={status} onClose={() => setOpen(false)} />}
    </>
  )
}

function EmergencyModal({ status, onClose }: { status: ReturnType<typeof useQuery<Status>>; onClose: () => void }) {
  const sites = useSites()
  const [excluded, setExcluded] = useState<string[]>([])
  const [changes, setChanges] = useState<Partial<Options>>({})
  const { pending, run } = useAction()
  const active = status.data?.active
  const items = sites.data?.items ?? []
  const enabled = items.filter((s) => s.enabled)
  // 空数组在服务端表示所有站点，因此未选中任何站点时必须阻止提交。
  const ids = enabled.map((s) => s.id).filter((id) => !excluded.includes(id))
  const disabled = !status.data || status.loading || !!status.error || (!active && !ids.length)

  const apply = async () => {
    if (disabled || !status.data) return
    const options = { ...status.data.options, ...changes }
    const ok = await run('emergency', async () => {
      const next = active
        ? await api.post<Status>('/emergency/disable')
        : await api.post<Status>('/emergency/enable', { site_ids: ids, ...options })
      status.setData(() => next)
      window.dispatchEvent(new Event('mogate:emergency-changed'))
    }, active ? '已恢复原有防护配置' : '紧急防护已生效')
    if (ok) onClose()
    else void status.reload()
  }

  return (
    <Dialog
      width="35rem"
      title={<span className="flex items-center gap-2"><ShieldAlert size={18} className="text-danger-text" />{active ? '紧急防护生效中' : '紧急防护'}</span>}
      onClose={() => !pending && onClose()}
      footer={
        <>
          <Button variant="ghost" disabled={!!pending} onClick={onClose}>取消</Button>
          <Button variant={active ? 'primary' : 'danger'} icon={active ? RotateCcw : ShieldAlert} disabled={disabled} loading={!!pending} onClick={apply}>
            {active ? '一键恢复常态' : '立即开启紧急防护'}
          </Button>
        </>
      }
    >
      <Async q={status}>
        {(state) => state.active ? (
          <ActiveStatus state={state} sites={items} />
        ) : (
          <fieldset disabled={!!pending} className="space-y-4">
            <p className="text-[13px] leading-5 text-ink-2">
              选中站点将切换为拦截模式，启用 Coraza 和 CC 防护。系统会自动保存原配置快照，支持一键无损恢复。
            </p>
            <Async q={sites}>
              {() => enabled.length ? (
                <section>
                  <div className="mb-2 flex items-center justify-between">
                    <h3 className="text-sm font-medium">已启用站点 <span className="num text-ink-2">{ids.length} / {enabled.length}</span></h3>
                    <Button small variant="ghost" onClick={() => setExcluded(ids.length === enabled.length ? ids : [])}>
                      {ids.length === enabled.length ? '取消全选' : '全选'}
                    </Button>
                  </div>
                  <div className="max-h-36 divide-y divide-line overflow-y-auto rounded-lg border border-line bg-surface">
                    {enabled.map((s) => (
                      <label key={s.id} className="flex cursor-pointer items-center gap-2.5 px-3 py-2.5 hover:bg-hover">
                        <input type="checkbox" className="size-4 shrink-0 accent-accent" checked={!excluded.includes(s.id)}
                          onChange={(e) => setExcluded(e.target.checked ? excluded.filter((id) => id !== s.id) : [...excluded, s.id])} />
                        <span className="truncate text-sm">{s.name}</span>
                        <span className="ml-auto max-w-1/2 truncate text-xs text-ink-2">{s.domains?.[0]}:{s.listen_port}</span>
                      </label>
                    ))}
                  </div>
                </section>
              ) : <p className="text-sm text-warn-text">没有已启用的站点，请先在防护站点中启用站点。</p>}
            </Async>
            <Overrides options={{ ...state.options, ...changes }} update={(patch) => setChanges((prev) => ({ ...prev, ...patch }))} />
          </fieldset>
        )}
      </Async>
    </Dialog>
  )
}

function Overrides({ options, update }: { options: Options; update?: (patch: Partial<Options>) => void }) {
  const rows = [
    ['enable_challenge', '全站人机验证五秒盾'],
    ['tighten_cc', `拉紧 CC 限流（${options.cc_max_requests} 次 / ${options.cc_window_seconds} 秒）`],
    ['cn_only', '临时仅允许中国大陆访问'],
    ['enable_waiting_room', '临时开启等候室'],
  ] as const
  return (
    <section>
      <h3 className="mb-2 text-sm font-medium">{update ? '临时防护选项' : '生效中的防护'}</h3>
      <div className="divide-y divide-line rounded-lg border border-line bg-surface text-sm">
        {!update && <p className="px-3 py-2.5">拦截模式 · Coraza 和 CC 防护</p>}
        {rows.map(([key, label]) => (update || options[key]) && (
          <div key={key} className="flex flex-wrap items-center justify-between gap-2 px-3 py-2.5">
            <span>{label}</span>
            {update && <Switch label={label} checked={options[key]} onChange={(value) => update({ [key]: value })} />}
            {key === 'enable_challenge' && options.enable_challenge && (update ? (
              <Segmented full label="验证方式" value={options.challenge_mode} options={[...modes]} onChange={(challenge_mode) => update({ challenge_mode })} />
            ) : <span className="text-ink-2">{modes.find((mode) => mode.value === options.challenge_mode)?.label}</span>)}
          </div>
        ))}
      </div>
    </section>
  )
}

function ActiveStatus({ state, sites }: { state: Status; sites: Site[] }) {
  return (
    <div className="space-y-4 text-sm">
      <dl className="grid grid-cols-[auto_1fr] gap-x-4 gap-y-2">
        <dt className="text-ink-2">开启时间</dt><dd className="num">{dateTime(state.activated_at)}</dd>
        <dt className="text-ink-2">操作员</dt><dd className="break-all">{state.activated_by}</dd>
        <dt className="text-ink-2">受影响站点</dt>
        <dd className="max-h-32 overflow-auto break-all">{state.site_ids.map((id) => sites.find((s) => s.id === id)?.name ?? id).join('、')}</dd>
      </dl>
      <Overrides options={state.options} />
      <p className="text-[13px] leading-5 text-ink-2">恢复后将移除临时 CC 规则，并将防护模式、引擎、人机验证、地区限制及等候室还原至开启前的快照。</p>
    </div>
  )
}
