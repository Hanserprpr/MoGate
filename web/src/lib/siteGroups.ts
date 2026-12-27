import type { Site } from './types'

// One site ID belongs to exactly one group. Aliases stay on their original
// site; neither a shared suffix nor a shared wildcard makes two names equal.
export function groupSites(sites: Site[]) {
  const grouped = new Map<string, Site[]>()
  for (const site of sites) {
    if (site.stream) continue
    const domain = site.domains?.[0]?.trim().toLowerCase().replace(/\.$/, '') || ''
    const members = grouped.get(domain)
    if (members) members.push(site)
    else grouped.set(domain, [site])
  }
  return Array.from(grouped, ([domain, members]) => ({
    domain,
    label: domain === '*' ? '* 任意域名' : domain || '未指定域名',
    members,
  }))
}

export function setSiteSelection(previous: Set<string>, sites: Site[], checked: boolean) {
  const next = new Set(previous)
  for (const site of sites) {
    if (checked) next.add(site.id)
    else next.delete(site.id)
  }
  return next
}

// Only sum measured traffic. A mixed group uses the totals of the reporting
// listeners as its denominator, never an average of their individual rates.
export function groupTraffic(sites: Pick<Site, 'traffic_state' | 'requests_24h' | 'blocked_24h'>[]) {
  let requests = 0
  let blocked = 0
  let measured = 0
  let partial = false
  for (const site of sites) {
    if (site.traffic_state === 'unavailable') continue
    measured++
    partial ||= site.traffic_state === 'partial'
    requests += site.requests_24h
    blocked += site.blocked_24h
  }
  if (!measured) return null
  return { requests, blocked, partial: partial || measured < sites.length, rate: requests ? (blocked / requests) * 100 : 0 }
}
