import { FileCode2, Gauge } from 'lucide-react'
import { useState } from 'react'
import { Link } from 'react-router-dom'
import { EngineNotice } from '../../components/EngineNotice'
import { Async, Button, cx, Field, NumberInput, Panel, Segmented, Skeleton, Switch, tone } from '../../components/ui'
import { WriteFields } from '../../lib/access'
import { api } from '../../lib/api'
import { int } from '../../lib/format'
import { inRange } from '../../lib/form'
import { useAction, useQuery } from '../../lib/hooks'
import { CRS_LEVELS } from '../../lib/meta'
import type { CorazaGroup, CorazaGroups } from '../../lib/types'

export function CorazaTab() {
  const q = useQuery<CorazaGroups>('/rules/coraza/groups')
  return (
    <div className="module-stack">
      <EngineNotice engine="coraza" />
      <Async q={q} skeleton={<div className="space-y-4"><Skeleton className="h-44" /><Skeleton className="h-80" /></div>}>
        {(d) => (
          <>
            <WriteFields><Sensitivity key={`${d.paranoia_level}/${d.anomaly_threshold}`} d={d} onSaved={q.reload} /></WriteFields>
            <section className="space-y-3">
              <h2 className="text-sm font-semibold">攻击分类</h2>
              <WriteFields>
                <div className="grid grid-cols-[repeat(auto-fill,minmax(min(100%,15rem),1fr))] gap-3">
                  {(d.groups ?? []).map((g) => (
                    <GroupCard
                      key={g.id}
                      g={g}
                      onChange={(enabled) => q.setData((prev) => ({ ...prev, groups: (prev.groups ?? []).map((x) => (x.id === g.id ? { ...x, enabled } : x)) }))}
                    />
                  ))}
                </div>
              </WriteFields>
            </section>
          </>
        )}
      </Async>
    </div>
  )
}

function Sensitivity({ d, onSaved }: { d: CorazaGroups; onSaved: () => void }) {
  const [level, setLevel] = useState(d.paranoia_level)
  const [threshold, setThreshold] = useState(d.anomaly_threshold)
  const { pending, run } = useAction()
  const valid = inRange(threshold, 1, 1000)
  const dirty = level !== d.paranoia_level || threshold !== d.anomaly_threshold
  const save = async () => {
    if (!valid) return
    if (await run('save', () => api.put('/rules/coraza/settings', { paranoia_level: level, anomaly_threshold: threshold }), '检测强度已保存')) onSaved()
  }
  return (
    <Panel title="检测强度" className="@container" icon={Gauge} color="--engine-coraza">
      <form
        noValidate
        className="grid gap-x-8 gap-y-4 @min-[47rem]:grid-cols-[minmax(0,1fr)_16rem_auto]"
        onSubmit={(e) => {
          e.preventDefault()
          void save()
        }}
      >
        <div>
          <p className="mb-1 text-[13px] font-medium text-ink-2">Paranoia Level（偏执等级）</p>
          <Segmented
            full
            label="Paranoia Level"
            value={String(level)}
            options={CRS_LEVELS.map((l, i) => ({
              value: String(i + 1),
              label: (
                <>
                  <span className="num">{i + 1}</span> {l.name}
                </>
              ),
            }))}
            tone={() => 'bg-accent-soft text-accent-text'}
            onChange={(v) => setLevel(Number(v))}
          />
          <p className="mt-1 text-xs text-ink-3">{CRS_LEVELS[level - 1]?.text}</p>
        </div>
        <Field label="异常评分阈值" error={valid ? null : '请填写 1 到 1000 的整数'} hint="累计得分达到该值时拦截。值越小越严格，CRS 默认 5。">
          <NumberInput min={1} max={1000} value={threshold} onValue={setThreshold} />
        </Field>
        <div className="flex items-start gap-2 @min-[47rem]:pt-6">
          <Button variant="primary" type="submit" loading={!!pending} disabled={!dirty}>
            保存检测强度
          </Button>
        </div>
      </form>
    </Panel>
  )
}

function GroupCard({ g, onChange }: { g: CorazaGroup; onChange: (v: boolean) => void }) {
  const { pending, run } = useAction()
  const toggle = async (enabled: boolean) => {
    if (await run('toggle', () => api.put(`/rules/coraza/groups/${g.id}`, { enabled }), `${g.name}已${enabled ? '开启' : '关闭'}`)) onChange(enabled)
  }
  return (
    <section className="card flex flex-col gap-3 p-5" style={tone(g.enabled ? '--engine-coraza' : '--text-muted')}>
      <div className="flex items-start gap-3">
        <span className="tile">
          <FileCode2 size={17} aria-hidden />
        </span>
        <div className="min-w-0 flex-1">
          <h3 className="font-medium">{g.name}</h3>
          <p className="num text-xs wrap-anywhere text-ink-3">{g.crs_file}</p>
        </div>
        <Switch checked={g.enabled} disabled={!!pending} onChange={toggle} label={g.name} />
      </div>
      <p className={cx('mt-auto flex flex-wrap justify-between gap-x-2 text-[13px] text-ink-2', !g.enabled && 'opacity-80')}>
        <span>
          <span className="num text-ink">{int(g.rule_count)}</span> 条规则
        </span>
        {g.hits_24h > 0 ? (
          <Link to="/events?engine=coraza&range=24h" className="underline underline-offset-2">
            24h 命中 <span className="num text-ink">{int(g.hits_24h)}</span>
          </Link>
        ) : (
          <span>
            24h 命中 <span className="num text-ink">0</span>
          </span>
        )}
      </p>
    </section>
  )
}
