import type { CustomRule, RuleCondition } from './types'

const OPS: Record<string, string> = {
  eq: '@streq',
  neq: '!@streq',
  contains: '@contains',
  not_contains: '!@contains',
  prefix: '@beginsWith',
  suffix: '@endsWith',
  regex: '@rx',
  cidr: '@ipMatch',
}

const variable = (c: RuleCondition) =>
  ({
    uri: 'REQUEST_FILENAME',
    ip: 'REMOTE_ADDR',
    method: 'REQUEST_METHOD',
    ua: 'REQUEST_HEADERS:User-Agent',
    header: `REQUEST_HEADERS:${c.key}`,
    query: c.key ? `ARGS_GET:${c.key}` : 'QUERY_STRING',
    body: 'REQUEST_BODY',
    rule_id: 'MATCHED_RULE_ID',
  })[c.field] ?? c.field

/** 编辑时的即时预览，与后端 generated_seclang 使用同一格式；保存后以后端生成的为准 */
export function toSecLang(rule: Pick<CustomRule, 'logic' | 'action' | 'status_code'> & { conditions: RuleCondition[] }): string {
  const action = { allow: 'allow', observe: 'pass,log' }[rule.action as string] ?? `deny,status:${rule.status_code || 403}`
  const last = rule.conditions.length - 1
  return rule.conditions
    .map((c, i) => {
      let act = action
      if (rule.logic === 'AND') {
        act = i === 0 ? action : ''
        if (i < last) act = act ? `${act},chain` : 'chain'
      }
      return `SecRule ${JSON.stringify(variable(c))} ${JSON.stringify(`${OPS[c.operator] ?? c.operator} ${c.value}`)} ${JSON.stringify(act)}`
    })
    .join('\n')
}
