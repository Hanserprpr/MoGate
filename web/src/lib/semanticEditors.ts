import type { Errors } from './form'
import type { SemanticEditor } from './types'

export const MAX_SEMANTIC_EDITORS = 32
export const EDITOR_METHODS = ['GET', 'POST', 'PUT', 'PATCH'] as const
export const EDITOR_SOURCES: Record<SemanticEditor['source'], string> = {
  query: '查询参数',
  form: '表单',
  multipart: '分段表单文本',
  json: 'JSON',
  xml: 'XML',
}

const dotSegment = (s: string) => s === '.' || s === '..'
const validSegment = (s: string) => !dotSegment(s) && /^[A-Za-z0-9_.-]+$/.test(s)

export function semanticEditorErrors(rules: SemanticEditor[] = []): Errors {
  const errors: Errors = {}
  const seen = new Map<string, number>()
  rules.forEach(({ method, path, source, field, language }, i) => {
    const key = `semantic_${i}_`
    if (language !== 'sql' && language !== 'template') errors[key + 'language'] = '请选择编辑语言'
    if (!EDITOR_METHODS.includes(method)) errors[key + 'method'] = '请选择请求方法'
    if (!Object.hasOwn(EDITOR_SOURCES, source)) errors[key + 'source'] = '请选择字段来源'
    if (method === 'GET' && source !== 'query') errors[key + 'source'] = 'GET 仅支持查询参数'
    if (path.length > 256 || !/^\/[A-Za-z0-9._~/-]*$/.test(path) || path.includes('//') || path.split('/').some(dotSegment)) {
      errors[key + 'path'] = '请填写以 / 开头的准确路径，最多 256 个 ASCII 字符，不含查询串、通配符、双斜杠或点路径段'
    }
    if (source === 'json' || source === 'xml') {
      const parts = field.slice(1).split('/')
      if (!field.startsWith('/') || field.length > 128 || parts.length > 16 || !parts.every(validSegment)) {
        errors[key + 'field'] = '请填写以 / 开头的绝对路径，最多 16 段、128 个字符，每段仅含英文字母、数字、点、下划线或短横线'
      }
    } else if (field.length > 128 || !validSegment(field)) {
      errors[key + 'field'] = '请填写单个参数名，最多 128 个字符，仅含英文字母、数字、点、下划线或短横线'
    }
    const id = JSON.stringify([method, path, source, field.toLowerCase()])
    const prev = seen.get(id)
    if (prev !== undefined) errors[key + 'field'] ??= `与第 ${prev + 1} 条重复，同一字段只能指定一种语言`
    else seen.set(id, i)
    if (i >= MAX_SEMANTIC_EDITORS) errors[key + 'field'] = `最多配置 ${MAX_SEMANTIC_EDITORS} 个字段`
  })
  return errors
}
