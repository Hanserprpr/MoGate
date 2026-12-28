import { Plus, Trash2 } from 'lucide-react'
import type { Errors } from '../lib/form'
import { EDITOR_METHODS, EDITOR_SOURCES, MAX_SEMANTIC_EDITORS } from '../lib/semanticEditors'
import type { SemanticEditor } from '../lib/types'
import { Button, Field, IconButton } from './ui'

interface Props {
  value: SemanticEditor[]
  errors: Errors
  onChange: (rules: SemanticEditor[]) => void
}

export function SemanticEditorFields({ value, errors, onChange }: Props) {
  return (
    <div className="space-y-3">
      {value.map((item, i) => {
        const update = (patch: Partial<SemanticEditor>) => onChange(value.map((v, j) => i === j ? { ...v, ...patch } : v))
        const key = `semantic_${i}_`
        const structured = item.source === 'json' || item.source === 'xml'
        return (
          <fieldset key={i} className="min-w-0 space-y-3 rounded-control border border-line p-3">
            <div className="flex items-center justify-between">
              <span className="text-[13px] font-medium text-ink-2">编辑字段 {i + 1}</span>
              <IconButton icon={Trash2} label={`移除编辑字段 ${i + 1}`} danger onClick={() => onChange(value.filter((_, j) => i !== j))} />
            </div>
            <div className="grid gap-3 sm:grid-cols-3">
              <Field label="编辑语言" error={errors[key + 'language']}>
                <select className="input" value={item.language} onChange={(e) => update({ language: e.target.value as SemanticEditor['language'] })}>
                  <option value="sql">SQL</option>
                  <option value="template">模板</option>
                </select>
              </Field>
              <Field label="请求方法" error={errors[key + 'method']}>
                <select className="input" value={item.method} onChange={(e) => {
                  const method = e.target.value as SemanticEditor['method']
                  update({ method, source: method === 'GET' ? 'query' : item.source })
                }}>
                  {EDITOR_METHODS.map((method) => <option key={method}>{method}</option>)}
                </select>
              </Field>
              <Field label="字段来源" error={errors[key + 'source']}>
                <select className="input" value={item.source} disabled={item.method === 'GET'} onChange={(e) => update({ source: e.target.value as SemanticEditor['source'] })}>
                  {Object.entries(EDITOR_SOURCES).map(([source, label]) => <option key={source} value={source}>{label}</option>)}
                </select>
              </Field>
            </div>
            <div className="grid gap-3 sm:grid-cols-2">
              <Field label="请求路径" required error={errors[key + 'path']} hint="仅填写路径，不含查询串或通配符。">
                <input className="input num" maxLength={256} spellCheck={false} placeholder="/reports/save" value={item.path} onChange={(e) => update({ path: e.target.value })} />
              </Field>
              <Field label={structured ? '字段绝对路径' : '参数名'} required error={errors[key + 'field']}
                hint={item.source === 'xml' ? '仅限单一文本节点，不含属性或混合内容。' : item.source === 'json' ? '数组下标从 0 开始，不支持通配符。' : '只匹配一个完整参数名。'}>
                <input className="input num" maxLength={128} spellCheck={false} placeholder={item.source === 'json' ? '/document/0/text' : item.source === 'xml' ? '/document/text' : 'content'}
                  value={item.field} onChange={(e) => update({ field: e.target.value })} />
              </Field>
            </div>
          </fieldset>
        )
      })}
      <Button small icon={Plus} disabled={value.length >= MAX_SEMANTIC_EDITORS}
        onClick={() => onChange([...value, { language: 'sql', method: 'POST', path: '', source: 'form', field: '' }])}>
        添加编辑字段
      </Button>
    </div>
  )
}
