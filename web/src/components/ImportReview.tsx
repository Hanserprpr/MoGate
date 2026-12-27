import { Switch } from './ui'

export function ImportReview({ notes, reviewed, onChange }: {
  notes?: string[]
  reviewed: boolean
  onChange?: (reviewed: boolean) => void
}) {
  if (!notes?.length) return null
  return (
    <div className="space-y-2 rounded-control bg-warn-soft p-3 text-[13px] text-warn-text [overflow-wrap:anywhere]">
      <p className="font-medium">Nginx 导入草稿 · 请管理员核对以下配置后再启用</p>
      <ul className="list-disc space-y-1 pl-4">{notes.map((note, i) => <li key={i}>{note}</li>)}</ul>
      {onChange && <Switch showLabel label="已核对转换差异，保存时解除草稿限制" checked={reviewed} onChange={onChange} />}
    </div>
  )
}
