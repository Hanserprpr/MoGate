import { Select } from '../../components/Select'
import { ClipboardList, RefreshCw } from 'lucide-react'
import { useState } from 'react'
import { Async, Badge, Button, Empty, Field, IconButton, Pagination, Panel, SkeletonRows } from '../../components/ui'
import { qs } from '../../lib/api'
import { dateTime } from '../../lib/format'
import { useDebounced, useQuery } from '../../lib/hooks'
import { AUDIT_ACTIONS, auditLabel, auditTone } from '../../lib/meta'
import type { AuditPage } from '../../lib/types'

const SIZE = 15

export function Audit() {
  const [page, setPage] = useState(1)
  const [action, setAction] = useState('')
  const [search, setSearch] = useState('')
  const [user, setUser] = useState('')
  const [start, setStart] = useState('')
  const [end, setEnd] = useState('')
  const username = useDebounced(user.trim(), 300)
  const invalid = !!(start && end && Date.parse(start) > Date.parse(end))
  const text = useDebounced(search.trim(), 300)
  const q = useQuery<AuditPage>(invalid ? null : `/system/audit${qs({ page, page_size: SIZE, action, q: text, username,
    start: start ? new Date(start).toISOString() : '', end: end ? new Date(end).toISOString() : '' })}`, { resetOnChange: true })
  const filtered = !!(action || text || username || start || end)

  return (
    <Panel
      title="管理员操作审计"
      icon={ClipboardList}
      color="--accent-cyber"
      bodyClass=""
      actions={<IconButton label="刷新审计日志" icon={RefreshCw} onClick={() => void q.reload()} />}
    >
      <div className="flex flex-wrap gap-2 border-b border-line px-5 py-3">
        <input
          type="search"
          className="input sm:w-72!"
          aria-label="搜索审计日志"
          placeholder="搜索操作人、IP、对象或详情"
          value={search}
          onChange={(e) => {
            setSearch(e.target.value)
            setPage(1)
          }}
        />
        <Select
          className="sm:w-48!"
          aria-label="按操作筛选"
          value={action}
          onValue={(choice) => {
            setAction(choice)
            setPage(1)
          }}
        >
          <option value="">全部操作</option>
          {AUDIT_ACTIONS.map((a) => (
            <option key={a} value={a}>
              {auditLabel(a)}
            </option>
          ))}
        </Select>
      </div>
      <div className="grid gap-3 border-b border-line px-5 py-3 md:grid-cols-3">
        <Field label="操作人"><input className="input" placeholder="完整用户名" value={user} onChange={e => { setUser(e.target.value); setPage(1) }} /></Field>
        <Field label="开始时间"><input className="input" type="datetime-local" value={start} onChange={e => { setStart(e.target.value); setPage(1) }} /></Field>
        <Field label="结束时间" error={invalid ? '结束时间不能早于开始时间' : undefined}><input className="input" type="datetime-local" value={end} onChange={e => { setEnd(e.target.value); setPage(1) }} /></Field>
      </div>
      {!invalid && <Async q={q} skeleton={<div className="p-5"><SkeletonRows /></div>}>
        {(d) =>
          d.items?.length ? (
            <>
              <div className="overflow-x-auto" aria-busy={q.loading}>
                <table className="tbl min-w-[900px] table-fixed [&_td]:px-2.5! [&_th]:px-2.5!">
                  <colgroup>
                    <col className="w-40" />
                    <col className="w-24" />
                    <col className="w-34" />
                    <col className="w-34" />
                    <col className="w-[18%]" />
                    <col />
                    <col className="w-17" />
                  </colgroup>
                  <thead>
                    <tr>
                      <th scope="col">时间</th>
                      <th scope="col">操作人</th>
                      <th scope="col">客户端 IP</th>
                      <th scope="col">操作</th>
                      <th scope="col">对象</th>
                      <th scope="col">详情</th>
                      <th scope="col">结果</th>
                    </tr>
                  </thead>
                  <tbody>
                    {d.items.map((r) => (
                      <tr key={r.id}>
                        <td className="num text-xs whitespace-nowrap text-ink-2">{dateTime(r.timestamp)}</td>
                        <td className="truncate" title={r.username}>
                          {r.username === 'unknown' ? '未知' : r.username}
                        </td>
                        <td className="num truncate text-xs" title={r.client_ip}>
                          {r.client_ip}
                        </td>
                        <td title={r.action}>
                          <Badge tone={auditTone(r.action)}>{auditLabel(r.action)}</Badge>
                        </td>
                        <td className="truncate" title={r.target}>
                          {r.target || '无'}
                        </td>
                        <td className="truncate text-ink-2" title={r.detail}>
                          {r.detail || '无'}
                        </td>
                        <td>
                          <Badge tone={r.status === 'success' ? 'accent' : 'danger'}>{r.status === 'success' ? '成功' : '失败'}</Badge>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
              <Pagination page={page} size={SIZE} total={d.total} onPage={setPage} />
            </>
          ) : (
            <Empty
              icon={ClipboardList}
              title={filtered ? '没有符合条件的记录' : '还没有操作记录'}
              action={
                filtered && (
                  <Button
                    onClick={() => {
                      setSearch('')
                      setUser('')
                      setStart('')
                      setEnd('')
                      setAction('')
                      setPage(1)
                    }}
                  >
                    清除筛选
                  </Button>
                )
              }
            >
              {filtered ? '换个关键词，或查看全部操作。' : '登录、修改配置和规则后，会在这里留下记录。'}
            </Empty>
          )
        }
      </Async>}
    </Panel>
  )
}
