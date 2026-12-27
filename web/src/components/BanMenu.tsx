import { Ban } from 'lucide-react'
import { useAccess } from '../lib/access'
import { api } from '../lib/api'
import { useAction } from '../lib/hooks'
import { BAN_OPTIONS } from '../lib/meta'
import { Menu } from './Menu'
import { Button } from './ui'

/** 按 IP 快速封禁，先选时长再执行 */
export function BanMenu({ ip, reason, onDone }: { ip: string; reason: string; onDone: () => void }) {
  const { pending, run } = useAction()
  if (useAccess().readOnly) return null
  const ban = async (seconds: number, label: string) => {
    const body = { ip_cidr: ip, list_type: 'blacklist', duration_seconds: seconds, reason }
    if (await run('ban', () => api.post('/rules/ip', body), `已封禁 ${ip}（${label}）`)) onDone()
  }
  return (
    <Menu
      heading={`封禁 ${ip}`}
      items={BAN_OPTIONS.map((o) => ({ label: o.label, onSelect: () => ban(o.seconds, o.label) }))}
      trigger={(p) => (
        <Button small icon={Ban} loading={!!pending} aria-label={`封禁 ${ip}`} {...p}>
          封禁
        </Button>
      )}
    />
  )
}
