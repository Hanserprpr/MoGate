import { ListFilter, Pencil, Plus, RefreshCw, Rss, Trash2 } from 'lucide-react'
import { useState } from 'react'
import { confirmAction } from '../../components/Feedback'
import { FormDialog } from '../../components/FormDialog'
import { Async, Badge, Button, Empty, Field, IconButton, NumberInput, Panel, Switch } from '../../components/ui'
import { useAccess, WriteOnly } from '../../lib/access'
import { api } from '../../lib/api'
import { collect, inRange, validHttpUrl } from '../../lib/form'
import { dateTime, int, toDate } from '../../lib/format'
import { useAction, useQuery } from '../../lib/hooks'
import type { IPFeed } from '../../lib/types'

const path = (feed: IPFeed) => `/rules/feeds/${encodeURIComponent(feed.id)}`
const feedFields = (feed?: IPFeed) => ({
  name: feed?.name ?? '',
  url: feed?.url ?? '',
  enabled: feed ? !!feed.enabled : true,
  interval_hours: feed?.interval_hours ?? 6,
})

export function FeedsTab() {
  const { readOnly } = useAccess()
  const q = useQuery<{ items?: IPFeed[] | null }>('/rules/feeds', { interval: 30_000 })
  const [editing, setEditing] = useState<IPFeed | 'new' | null>(null)
  const { pending, run } = useAction()
  const busy = !!pending || q.loading

  const change = async (feed: IPFeed, action: 'toggle' | 'sync' | 'delete') => {
    const url = path(feed)
    if (
      action === 'delete' &&
      !(await confirmAction({
        title: `删除订阅「${feed.name || feed.id}」？`,
        body: '将停止同步并移除这条订阅提供的黑名单，手动名单不受影响。',
        danger: true,
        action: '删除订阅',
      }))
    )
      return
    if (action === 'sync') {
      await run(
        'sync' + feed.id,
        () => api.post<Pick<IPFeed, 'entry_count' | 'last_sync'>>(`${url}/sync`),
        (result) => (result?.entry_count == null ? '订阅已同步' : `已同步 ${int(result.entry_count)} 条记录`),
      )
      // 失败时也刷新，显示服务端记录的最近一次错误。
    } else if (action === 'toggle') {
      await run('toggle', () => api.put(url, { ...feedFields(feed), enabled: !feed.enabled }), feed.enabled ? '订阅已停用' : '订阅已启用')
    } else {
      await run('delete', () => api.del(url), '订阅已删除')
    }
    void q.reload()
  }

  return (
    <Panel
      title="外部黑名单订阅"
      icon={Rss}
      bodyClass=""
      actions={
        <WriteOnly>
          <Button variant="primary" icon={Plus} onClick={() => setEditing('new')}>
            添加订阅
          </Button>
        </WriteOnly>
      }
    >
      <Async q={q}>
        {({ items }) =>
          !items?.length ? (
            <Empty title="暂无黑名单订阅" icon={ListFilter}>
              可订阅可信来源的 IP 或 CIDR 文本列表，按设定间隔自动同步。
            </Empty>
          ) : (
            <ul className="divide-y divide-line">
              {items.map((feed) => (
                <li key={feed.id} className="grid items-center gap-4 px-5 py-4 lg:grid-cols-[minmax(0,1fr)_auto_auto]">
                  <div className="min-w-0 space-y-1">
                    <div className="flex items-center gap-3">
                      <Switch label={`启用订阅 ${feed.name || feed.id}`} checked={!!feed.enabled} disabled={readOnly || busy || !feed.id} onChange={() => change(feed, 'toggle')} />
                      <h3 className="truncate text-sm font-semibold">{feed.name || feed.id}</h3>
                      <Badge>每 {feed.interval_hours ?? 6} 小时</Badge>
                    </div>
                    <p className="num text-xs text-ink-2 [overflow-wrap:anywhere]">{feed.url || '—'}</p>
                    {feed.last_error && <p className="text-[13px] text-danger-text [overflow-wrap:anywhere]">最近同步失败 · {feed.last_error}</p>}
                  </div>
                  <dl className="flex gap-6 text-xs text-ink-2">
                    <div>
                      <dt>条目数</dt>
                      <dd className="num mt-1 text-[13px] text-ink">{int(feed.entry_count)}</dd>
                    </div>
                    <div>
                      <dt>上次同步</dt>
                      <dd className="num mt-1 text-[13px] text-ink">{toDate(feed.last_sync) ? dateTime(feed.last_sync) : '尚未同步'}</dd>
                    </div>
                  </dl>
                  <WriteOnly>
                    <div className="flex items-center gap-1">
                      <Button small icon={RefreshCw} disabled={busy || !feed.id} loading={pending === 'sync' + feed.id} onClick={() => change(feed, 'sync')}>
                        立即同步
                      </Button>
                      <IconButton label={`编辑订阅 ${feed.name}`} icon={Pencil} disabled={busy || !feed.id} onClick={() => setEditing(feed)} />
                      <IconButton label={`删除订阅 ${feed.name}`} icon={Trash2} danger disabled={busy || !feed.id} onClick={() => change(feed, 'delete')} />
                    </div>
                  </WriteOnly>
                </li>
              ))}
            </ul>
          )
        }
      </Async>
      {editing && <FeedForm feed={editing === 'new' ? undefined : editing} onClose={() => setEditing(null)} onSaved={q.reload} />}
    </Panel>
  )
}

function FeedForm({ feed, onClose, onSaved }: { feed?: IPFeed; onClose: () => void; onSaved: () => void }) {
  return (
    <FormDialog
      title={feed ? '编辑订阅' : '添加订阅'}
      initial={feedFields(feed)}
      validate={(f) =>
        collect({
          name: !f.name.trim() && '请填写订阅名称',
          url: !validHttpUrl(f.url.trim()) && '请填写完整的 HTTP 或 HTTPS 地址',
          interval: !inRange(f.interval_hours, 1, Number.MAX_SAFE_INTEGER) && '请填写正整数小时数',
        })
      }
      save={(f) => {
        const body = { ...f, name: f.name.trim(), url: f.url.trim() }
        return feed ? api.put(path(feed), body) : api.post('/rules/feeds', body)
      }}
      submitLabel={feed ? '保存订阅' : '添加订阅'}
      success={feed ? '订阅已更新' : '已添加订阅'}
      onClose={onClose}
      onSaved={onSaved}
    >
      {(f, set, err) => (
        <>
          <Field label="订阅名称" required error={err.name}>
            <input className="input" placeholder="FireHOL Level 1" value={f.name} onChange={(e) => set({ name: e.target.value })} />
          </Field>
          <Field label="订阅 URL" required error={err.url} hint="请使用可信的纯文本列表，每行一个 IP 或 CIDR。">
            <input
              type="url"
              className="input num"
              spellCheck={false}
              placeholder="https://example.com/blacklist.txt"
              value={f.url}
              onChange={(e) => set({ url: e.target.value })}
            />
          </Field>
          <Field label="同步间隔（小时）" required error={err.interval}>
            <NumberInput min={1} value={f.interval_hours} onValue={(interval_hours) => set({ interval_hours })} />
          </Field>
          <Switch label="启用订阅" showLabel checked={f.enabled} onChange={(enabled) => set({ enabled })} />
        </>
      )}
    </FormDialog>
  )
}
