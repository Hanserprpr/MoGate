import { TriangleAlert } from 'lucide-react'
import { engineStatus, type EngineMap } from '../lib/engines'
import { useQuery } from '../lib/hooks'
import type { EngineKey } from '../lib/types'

/** 引擎配置可以保存但实际不起作用时，在配置旁说明 */
export function EngineNotice({ engine }: { engine: EngineKey }) {
  const { data } = useQuery<EngineMap>('/engines')
  const note = data && engineStatus(data[engine]).note
  if (!note) return null
  return (
    <p className="flex items-start gap-2 rounded-control bg-warn-soft px-3 py-2 text-[13px] text-warn-text">
      <TriangleAlert size={14} className="mt-1 shrink-0" aria-hidden />
      {note}
    </p>
  )
}
