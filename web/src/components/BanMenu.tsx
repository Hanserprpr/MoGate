import { Ban } from 'lucide-react'
import { useAccess } from '../lib/access'
import { api } from '../lib/api'
import { useAction } from '../lib/hooks'
import { isLoopback } from '../lib/form'
import { BAN_OPTIONS } from '../lib/meta'
import { confirmAction } from './Feedback'
import { Menu } from './Menu'
import { Button } from './ui'

/** 按 IP 快速封禁，先选时长再执行 */
export function BanMenu({ ip, reason, onDone }: { ip: string; reason: string; onDone: () => void }) {
  const { pending, run } = useAction()
  const { admin, readOnly } = useAccess()
  if (readOnly || isLoopback(ip)) return null
  const ban = async (seconds: number, label: string) => {
    if (!seconds && !(await confirmAction({
      title: `永久封禁 ${ip}？`, body: '所有站点将持续拦截该地址，直到手动移除。共用出口的访客也会受到影响。', action: '永久封禁', danger: true,
    }))) return
    const body = { ip_cidr: ip, list_type: 'blacklist', duration_seconds: seconds, confirm_permanent: seconds === 0, reason }
    if (await run('ban', () => api.post('/rules/ip', body), `已封禁 ${ip}（${label}）`)) onDone()
  }
  return (
    <Menu
      heading={`封禁 ${ip}`}
      items={BAN_OPTIONS.filter((o) => o.seconds || admin).map((o) => ({ label: o.label, onSelect: () => ban(o.seconds, o.label) }))}
      trigger={(p) => (
        <Button small icon={Ban} loading={!!pending} aria-label={`封禁 ${ip}`} {...p}>
          封禁
        </Button>
      )}
    />
  )
}
