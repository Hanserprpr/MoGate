import { DatabaseBackup, Download, FileJson, Upload } from 'lucide-react'
import { useRef, useState } from 'react'
import { confirmAction } from '../../components/Feedback'
import { Button, Field, Panel, Segmented } from '../../components/ui'
import { api, ApiError } from '../../lib/api'
import { dateTime, int } from '../../lib/format'
import { useAction } from '../../lib/hooks'
import type { BackupBundle, ImportResult } from '../../lib/types'

type Mode = 'merge' | 'replace'
interface Picked {
  name: string
  bundle: BackupBundle
}

const MODES: Record<Mode, { label: string; hint: string }> = {
  merge: { label: '合并导入', hint: '编号相同的站点和规则会被文件中的内容覆盖，其余保留。文件中的系统设置、引擎和地区策略会覆盖当前设置。' },
  replace: { label: '替换覆盖', hint: '以文件为准，当前有而文件中没有的站点和规则会被删除。' },
}

function download(bundle: BackupBundle, full = false) {
  const d = new Date()
  const p = (n: number) => String(n).padStart(2, '0')
  const stamp = `${d.getFullYear()}${p(d.getMonth() + 1)}${p(d.getDate())}-${p(d.getHours())}${p(d.getMinutes())}${p(d.getSeconds())}`
  const url = URL.createObjectURL(new Blob([JSON.stringify(bundle, null, 2)], { type: 'application/json' }))
  const a = document.createElement('a')
  a.href = url
  a.download = `mogate-backup-${full ? 'full-' : ''}${stamp}.json`
  a.click()
  // 部分浏览器异步读取内容，延后释放
  setTimeout(() => URL.revokeObjectURL(url), 10_000)
}

function parseBundle(text: string): BackupBundle | string {
  let data: unknown
  try {
    data = JSON.parse(text)
  } catch {
    return '文件不是有效的 JSON，可能已损坏'
  }
  // 兼容直接保存的接口响应
  const raw = data && typeof data === 'object' && 'data' in data ? data.data : data
  if (!raw || typeof raw !== 'object' || !('version' in raw)) return '这不是 墨关 MoGate 的配置备份文件'
  const b = raw as BackupBundle
  if ([b.sites, b.ip_rules, b.custom_rules, b.cc_rules].some((v) => v != null && !Array.isArray(v))) return '备份文件的内容格式不正确'
  return b
}

export function Backup({ onImported }: { onImported: () => Promise<void> }) {
  const { pending, run } = useAction()
  const input = useRef<HTMLInputElement>(null)
  const [picked, setPicked] = useState<Picked | null>(null)
  const [error, setError] = useState('')
  const [mode, setMode] = useState<Mode>('merge')

  const exportRedacted = () =>
    run(
      'export',
      async () => {
        const bundle = await api.get<BackupBundle>('/system/backup/export')
        download(bundle)
      },
      '脱敏配置已导出',
    )

  const exportFull = (form: HTMLFormElement) =>
    run('full', async () => {
      const fields = new FormData(form)
      try {
        const bundle = await api.post<BackupBundle>('/system/backup/export', {
          include_secrets: true,
          password: fields.get('password'),
          totp_code: fields.get('totp_code'),
        }).finally(() => form.reset())
        download(bundle, true)
      } catch (err) {
        if (!(err instanceof ApiError) || err.status !== 401) throw err
        await api.get('/auth/me')
        throw new Error('密码或动态码不正确，请重新输入')
      }
    }, '完整配置已导出，请妥善保管文件')

  const pick = async (file: File | undefined) => {
    if (!file) return
    setPicked(null)
    setError('')
    let result: BackupBundle | string
    try {
      result = parseBundle(await file.text())
    } catch {
      result = '无法读取文件，请重新选择'
    }
    if (typeof result === 'string') setError(result)
    else setPicked({ name: file.name, bundle: result })
  }

  const importAll = async () => {
    if (!picked) return
    const sites = picked.bundle.sites?.length ?? 0
    const ok = await confirmAction({
      title: mode === 'replace' ? '用备份替换当前配置？' : '合并导入备份？',
      body: `${mode === 'replace' ? `当前全部站点和规则会被替换为文件中的 ${sites} 个站点及其规则。建议先导出当前配置。` : `将导入 ${sites} 个站点及其规则，编号相同的会被覆盖。`}导入后立即生效。`,
      action: MODES[mode].label,
      danger: mode === 'replace',
    })
    if (!ok) return
    const done = await run(
      'import',
      () => api.post<ImportResult>('/system/backup/import', { backup: picked.bundle, mode }),
      (r) => `已导入 ${r.imported_sites} 个站点、${r.imported_rules} 条规则`,
    )
    if (!done) return
    setPicked(null)
    await onImported()
  }

  const b = picked?.bundle
  const counts: [string, number][] = b
    ? [
        ['站点', b.sites?.length ?? 0],
        ['IP 规则', b.ip_rules?.length ?? 0],
        ['自定义规则', b.custom_rules?.length ?? 0],
        ['CC 规则', b.cc_rules?.length ?? 0],
      ]
    : []

  return (
    <Panel title="配置备份与恢复" icon={DatabaseBackup} color="--accent-primary">
      <div className="space-y-5">
        <section>
          <h3 className="font-semibold">导出</h3>
          <p className="mt-1 mb-3 text-[13px] text-ink-2">默认导出站点、规则、引擎和系统设置，隐去密钥等敏感信息。备份不含攻击日志和管理员密码。</p>
          <Button variant="primary" icon={Download} loading={pending === 'export'} disabled={!!pending} onClick={exportRedacted}>
            导出脱敏配置 JSON
          </Button>
          <details
            className="mt-4 rounded-control border border-line p-4"
            onToggle={(e) => {
              if (!e.currentTarget.open) e.currentTarget.querySelector('form')?.reset()
            }}
          >
            <summary className="cursor-pointer text-sm font-medium">导出完整配置（含密钥，需二次认证）</summary>
            <p className="mt-2 text-[13px] text-warn-text">文件包含站点 TLS 私钥、Webhook URL、Redis 密码和 TLS 客户端私钥，以及 API 令牌。请加密保管，切勿分享。每次导出尝试都会记入审计日志。</p>
            <form method="post" className="mt-4 space-y-3" onSubmit={(e) => {
              e.preventDefault()
              void exportFull(e.currentTarget)
            }}>
              <fieldset disabled={!!pending} className="grid min-w-0 gap-3 sm:grid-cols-2">
                <Field label="当前密码" required>
                  <input className="input" name="password" type="password" autoComplete="current-password" required />
                </Field>
                <Field label="动态码（选填）" hint="如已开启两步验证请填写 6 位动态码">
                  <input className="input num" name="totp_code" inputMode="numeric" autoComplete="one-time-code" pattern="[0-9]{6}" maxLength={6} placeholder="6 位数字" />
                </Field>
              </fieldset>
              <Button type="submit" icon={Download} loading={pending === 'full'} disabled={!!pending}>验证并导出完整配置 JSON</Button>
            </form>
          </details>
        </section>
        <section className="border-t border-line pt-4">
          <h3 className="font-semibold">导入</h3>
          <p className="mt-1 mb-3 text-[13px] text-ink-2">使用脱敏备份恢复手动证书时，目标机器需保留对应的私钥。</p>
          <input
            ref={input}
            type="file"
            accept=".json,application/json"
            hidden
            onChange={(e) => {
              void pick(e.target.files?.[0])
              // 清空后可再次选择同一个文件
              e.target.value = ''
            }}
          />
          <Button icon={Upload} disabled={!!pending} onClick={() => input.current?.click()}>
            {picked ? '重新选择文件' : '导入配置备份'}
          </Button>
          <div role="status">{error && <p className="mt-2 text-[13px] text-danger-text">{error}</p>}</div>
          {b && (
            <div className="mt-3 space-y-4 rounded-control border border-line bg-(--bg-input) p-5">
              <div className="flex items-start gap-2">
                <FileJson size={18} className="mt-0.5 shrink-0 text-accent-text" aria-hidden />
                <div className="min-w-0">
                  <p className="num text-[13px] font-medium break-all">{picked.name}</p>
                  {b.exported_at && <p className="text-xs text-ink-2">导出于 {dateTime(b.exported_at)}</p>}
                </div>
              </div>
              <dl className="grid grid-cols-2 gap-3 sm:grid-cols-4">
                {counts.map(([label, n]) => (
                  <div key={label}>
                    <dt className="text-xs text-ink-2">{label}</dt>
                    <dd className="num text-lg font-semibold">{int(n)}</dd>
                  </div>
                ))}
              </dl>
              {!!b.sites?.length && (
                <p className="text-xs break-words text-ink-2">
                  {b.sites.slice(0, 6).map((s) => s.name || s.domains?.[0] || '未命名站点').join('、')}
                  {b.sites.length > 6 && ` 等 ${b.sites.length} 个站点`}
                </p>
              )}
              <div>
                <Segmented<Mode>
                  label="导入方式"
                  value={mode}
                  options={(['merge', 'replace'] as const).map((value) => ({ value, label: MODES[value].label }))}
                  onChange={setMode}
                />
                <p className={`mt-1.5 text-xs ${mode === 'replace' ? 'text-danger-text' : 'text-ink-2'}`}>{MODES[mode].hint}</p>
              </div>
              <div className="flex flex-wrap gap-2">
                <Button variant={mode === 'replace' ? 'danger' : 'primary'} loading={pending === 'import'} disabled={!!pending} onClick={importAll}>
                  {MODES[mode].label}
                </Button>
                <Button variant="ghost" disabled={!!pending} onClick={() => setPicked(null)}>
                  取消
                </Button>
              </div>
            </div>
          )}
        </section>
      </div>
    </Panel>
  )
}
