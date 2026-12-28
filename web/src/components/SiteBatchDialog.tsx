import { Select } from './Select'
import { useRef, useState } from 'react'
import { useAccess } from '../lib/access'
import { api, ApiError, errorText } from '../lib/api'
import { MODES } from '../lib/meta'
import { managedSite } from '../lib/routes'
import { deploymentNode } from '../lib/site'
import { toast } from '../lib/toast'
import type { Site, SiteMode } from '../lib/types'
import { Dialog } from './Dialog'
import { confirmAction } from './Feedback'
import { Badge, Button, Field, cx } from './ui'

interface Props {
  sites: Site[]
  nodeLabel: (id: string) => string
  onClose: () => void
  onSaved: () => void
}

type Action = 'enable' | 'disable' | SiteMode

const modeName = (value: SiteMode) => MODES.find((m) => m.value === value)?.label ?? value
const stateName = (enabled: boolean) => enabled ? '启用' : '停用'

function skipReason(site: Site, action: Action, admin: boolean) {
  if (site.stream) return '四层转发'
  if (action === 'enable' || action === 'disable') {
    if (action === 'enable' && site.import_review?.length) return '请先核对草稿'
    if (site.enabled === (action === 'enable')) return '状态相同'
    if (!admin && managedSite(site)) return '仅管理员可启停'
  } else if (site.mode === action) return '模式相同'
  return ''
}

export function SiteBatchDialog({ sites, nodeLabel, onClose, onSaved }: Props) {
  const { admin, readOnly } = useAccess()
  const [action, setAction] = useState<Action | ''>('')
  const [pending, setPending] = useState(false)
  const [failure, setFailure] = useState<{ message: string; refresh: boolean }>()
  const busy = useRef(false)
  const rows = sites.map((site) => ({ site, skip: action && skipReason(site, action, admin) }))
  const changes = rows.filter((row) => action && !row.skip)
  const skipped = sites.length - changes.length
  const mode = MODES.find((m) => m.value === action)
  const target = mode?.label ?? stateName(action === 'enable')
  const operation = mode ? `切换为${target}模式` : `${target}站点`
  const warning = mode ? `${mode.hint}。站点的启停状态保持不变。`
    : action === 'enable' ? '站点将开始接收流量。请先确认监听地址、证书和端口占用。'
    : '站点将停止接收流量，访客可能无法访问。'
  const danger = action === 'disable' || action === 'maintenance' || action === 'bypass'
  const disabled = readOnly || !changes.length || changes.length > 100 || !!failure?.refresh
  const refresh = () => {
    onSaved()
    onClose()
  }

  const submit = async () => {
    if (busy.current || disabled || !action) return
    busy.current = true
    try {
      const ok = await confirmAction({
        title: `确认${operation}？`,
        body: `将更新 ${changes.length} 个站点，跳过 ${skipped} 个。${warning}`,
        action: `确认更新 ${changes.length} 个站点`,
        danger,
      })
      if (!ok) return
      setFailure(undefined)
      setPending(true)
      const result = await api.post<{ updated: number }>('/sites/batch', {
        ids: changes.map(({ site }) => site.id),
        expected_updated_at: Object.fromEntries(changes.map(({ site }) => [site.id, site.updated_at])),
        ...(mode ? { mode: mode.value } : { enabled: action === 'enable' }),
      })
      if (!Number.isInteger(result?.updated) || result.updated < 0 || result.updated > changes.length) {
        throw new Error('无效的批量操作回执')
      }
      toast.ok(`已更新 ${result.updated} 个站点，跳过 ${sites.length - result.updated} 个`)
      refresh()
    } catch (err) {
      if (err instanceof ApiError && err.status >= 400 && err.status < 500 && err.status !== 408) {
        setFailure({ message: errorText(err), refresh: err.status === 409 || err.status === 404 })
      } else {
        setFailure({ message: '暂时无法确认更新结果，请刷新站点并核对当前状态。', refresh: true })
      }
    } finally {
      busy.current = false
      setPending(false)
    }
  }

  return (
    <Dialog
      title="批量管理站点"
      width="42rem"
      onClose={() => !busy.current && onClose()}
      footer={
        <>
          {failure && <p role="alert" className="w-full text-[13px] text-danger-text [overflow-wrap:anywhere]">{failure.message}</p>}
          <Button disabled={pending} onClick={onClose}>取消</Button>
          {failure?.refresh ? <Button variant="primary" onClick={refresh}>刷新站点</Button> : (
            <Button variant={danger ? 'danger' : 'primary'} disabled={disabled} loading={pending} onClick={submit}>
              {pending ? '正在更新' : changes.length ? `核对 ${changes.length} 个站点` : '核对变更'}
            </Button>
          )}
        </>
      }
    >
      <div className="space-y-3">
        <Field label="批量操作">
          <Select className="max-md:min-h-11!" disabled={pending || !!failure?.refresh || readOnly} value={action}
            onValue={(choice) => { setAction(choice as Action); setFailure(undefined) }}>
            <option value="" disabled>请选择操作</option>
            <optgroup label="启停状态">
              <option value="enable">启用站点</option>
              <option value="disable">停用站点</option>
            </optgroup>
            <optgroup label="防护模式">
              {MODES.map((m) => <option value={m.value} key={m.value}>切换为{m.label}模式</option>)}
            </optgroup>
          </Select>
        </Field>
        {action && <p className={cx('text-[13px]', danger ? 'text-warn-text' : 'text-ink-2')}>{warning}</p>}
        <div aria-live="polite" className="text-[13px] font-medium">
          已选 {sites.length} 个站点{action && ` · 将更新 ${changes.length} 个 · 跳过 ${skipped} 个`}
          {changes.length > 100 && <p className="text-danger-text">每批最多更新 100 个站点，请返回缩小选择范围。</p>}
        </div>
        <ul className="divide-y divide-line rounded-lg border border-line bg-surface">
          {rows.map(({ site, skip }) => (
            <li key={site.id} className="flex flex-col gap-1.5 px-3 py-2.5 text-[13px] sm:flex-row sm:items-center sm:justify-between sm:gap-4">
              <div className="min-w-0 space-y-1 [overflow-wrap:anywhere]">
                <div className="font-medium">
                  {site.domains?.join('、') || site.name}
                  {!!site.import_review?.length && <span className="ml-2"><Badge tone="warn">待核对草稿</Badge></span>}
                </div>
                <div className="text-xs text-ink-2">
                  {site.name && site.domains?.length && !site.domains.includes(site.name) ? `${site.name} · ` : ''}
                  {nodeLabel(deploymentNode(site))} · {site.tls_enabled ? 'HTTPS' : 'HTTP'} :{site.listen_port}
                  {' · '}{site.listen_addresses?.join('、') || '全部地址'}
                </div>
              </div>
              <div className="shrink-0 sm:text-right">
                <span className="text-ink-2">{stateName(site.enabled)} · {modeName(site.mode)}</span>
                {action && (skip
                  ? <span className="ml-2 text-xs text-ink-2 sm:ml-0 sm:block">跳过 · {skip}</span>
                  : <span className="ml-2 font-medium text-accent-text">→ {mode ? `${stateName(site.enabled)} · ${target}` : `${target} · ${modeName(site.mode)}`}</span>)}
              </div>
            </li>
          ))}
        </ul>
      </div>
    </Dialog>
  )
}
