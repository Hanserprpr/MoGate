import { useFleet } from './Layout'
import { Field } from './ui'

export function DeploymentField({ value, onChange }: { value: string; onChange: (id: string) => void }) {
  const nodes = useFleet().data?.items ?? []
  return (
    <Field label="部署节点" hint="指定远程节点后，站点仅在目标主机运行，不占用主控端口。">
      <select className="input" value={value} onChange={(e) => onChange(e.target.value)}>
        <option value="">本机（主控）</option>
        <option value="*">全部节点</option>
        {value && value !== '*' && !nodes.some((n) => n.id === value) && <option value={value}>{value}（未在列表中）</option>}
        {nodes.map((n) => <option key={n.id} value={n.id}>{n.name || n.id} ({n.group || n.ip || n.id})</option>)}
      </select>
    </Field>
  )
}
