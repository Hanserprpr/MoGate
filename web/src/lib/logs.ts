export function saveLines(name: string, rows: unknown[]) {
  const link = document.createElement('a')
  const url = URL.createObjectURL(new Blob(rows.map(e => JSON.stringify(e, (key, value) => key === 'detail_cursor' ? undefined : value) + '\n'), { type: 'application/x-ndjson' }))
  link.href = url
  link.download = `mogate-${name}-${Date.now()}.jsonl`
  link.click()
  setTimeout(() => URL.revokeObjectURL(url), 1000)
}
