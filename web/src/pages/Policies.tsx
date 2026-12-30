import { Select } from '../components/Select'
import { useSearchParams } from 'react-router-dom'
import { Ban, Braces, ScanEye, EarthLock, FileLock2, Gauge, ListFilter, LockKeyhole, ShieldCheck, SlidersHorizontal, Users } from 'lucide-react'
import { cx, Tabs } from '../components/ui'
import { APIShieldTab } from './policies/APIShieldTab'
import { PresetsPatchesTab } from './policies/PresetsPatchesTab'
import { BotMonitorTab } from './policies/BotMonitorTab'
import { CCTab } from './policies/CCTab'
import { CorazaTab } from './policies/CorazaTab'
import { CustomTab } from './policies/CustomTab'
import { DLPTab } from './policies/DLPTab'
import { DynamicEncryptTab } from './policies/DynamicEncryptTab'
import { GeoTab } from './policies/GeoTab'
import { SmartBanTab } from './policies/SmartBanTab'
import { IPTab } from './policies/IPTab'
import { WaitingRoomTab } from './policies/WaitingRoomTab'

const GROUPS = [
  {
    label: '基础防护',
    items: [
      { value: 'web', label: 'Web 攻击防护', icon: ShieldCheck, Panel: CorazaTab },
      { value: 'ip', label: 'IP 与黑名单订阅', icon: ListFilter, Panel: IPTab },
      { value: 'smart-ban', label: '智能封禁', icon: Ban, Panel: SmartBanTab },
      { value: 'geo', label: '地区封禁（GeoIP）', icon: EarthLock, Panel: GeoTab },
    ],
  },
  {
    label: '抗压防爬',
    items: [
      { value: 'cc', label: 'CC 与人机验证', icon: Gauge, Panel: CCTab },
      { value: 'bot-monitor', label: '行为反爬', icon: ScanEye, Panel: BotMonitorTab },
      { value: 'waiting', label: '等候室限流', icon: Users, Panel: WaitingRoomTab },
    ],
  },
  {
    label: '业务进阶',
    items: [
      { value: 'custom', label: '自定义规则', icon: SlidersHorizontal, Panel: CustomTab },
      { value: 'encrypt', label: '页面动态加密', icon: LockKeyhole, Panel: DynamicEncryptTab },
      { value: 'dlp', label: '数据防泄漏（DLP）', icon: FileLock2, Panel: DLPTab },
      { value: 'apishield', label: 'API 安全与资产', icon: Braces, Panel: APIShieldTab },
    ],
  },
]
const ITEMS = GROUPS.flatMap((group) => group.items)
const WEB_TABS = [
  { value: 'coraza', label: 'OWASP CRS' },
  { value: 'presets', label: '防误报预设与 CVE 补丁' },
]

export default function Policies() {
  const [params, setParams] = useSearchParams()
  const tab = params.get('tab')
  const presets = tab === 'presets' || tab === 'patches' || (tab === 'web' && params.get('sub') === 'presets')
  const key = tab === 'api-shield' ? 'apishield' : tab
  // 旧版 coraza、presets、patches 链接与默认入口都落在 Web 攻击防护。
  const { value, Panel } = ITEMS.find((item) => item.value === key) ?? ITEMS[0]
  const sub = presets ? 'presets' : 'coraza'
  const choose = (next: string) => {
    if (next === value) return
    // 按站点配置的策略之间切换时沿用所选站点
    const site = params.get('site_id')
    setParams(site ? { tab: next, site_id: site } : { tab: next })
  }

  return (
    <div className="grid items-start gap-4 lg:grid-cols-[13.5rem_1fr]">
      <Select aria-label="策略类型" className="lg:hidden" value={value} onValue={choose}>
        {GROUPS.map((group) => (
          <optgroup key={group.label} label={group.label}>
            {group.items.map((item) => <option key={item.value} value={item.value}>{item.label}</option>)}
          </optgroup>
        ))}
      </Select>
      <nav aria-label="策略类型" className="card sticky top-18 max-h-[calc(100dvh-5.5rem)] divide-y divide-line overflow-y-auto max-lg:hidden">
        {GROUPS.map((group) => (
          <section key={group.label} className="space-y-1 p-2">
            <h2 className="px-3 py-1.5 text-xs font-medium text-ink-2">{group.label}</h2>
            {group.items.map(({ value: id, label, icon: Icon }) => (
              <button
                key={id}
                type="button"
                aria-current={id === value ? 'page' : undefined}
                className={cx(
                  'flex w-full items-center gap-2 rounded-lg px-3 py-2 text-left text-[13px] transition-colors',
                  id === value ? 'bg-accent-soft font-medium text-accent-text' : 'text-ink-2 hover:bg-hover hover:text-ink',
                )}
                onClick={() => choose(id)}
              >
                <Icon size={16} aria-hidden />{label}
              </button>
            ))}
          </section>
        ))}
      </nav>
      <div className="min-w-0 space-y-4">
        {value === 'web' ? (
          <>
            <Tabs
              label="Web 攻击防护"
              idPrefix="policy-web"
              tabs={WEB_TABS}
              value={sub}
              onChange={(next) => setParams(next === 'presets' ? { tab: 'web', sub: next } : { tab: 'web' })}
            />
            <div role="tabpanel" id="policy-web-panel" aria-labelledby={`policy-web-tab-${sub}`}>
              {presets ? <PresetsPatchesTab /> : <CorazaTab />}
            </div>
          </>
        ) : <Panel />}
      </div>
    </div>
  )
}
