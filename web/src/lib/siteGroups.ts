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
