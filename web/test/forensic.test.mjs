import { test } from 'node:test'
import assert from 'node:assert/strict'
import { highlight } from '../src/lib/forensic.ts'

test('redaction markers do not identify the matching header', () => {
  const raw = 'Cookie: [redacted]\r\nReferer: [redacted]\r\n'
  assert.deepEqual(highlight(raw, '[redacted]'), { found: false, segments: [{ text: raw, hit: false }] })
})

test('ordinary captures still highlight the original encoded text', () => {
  const raw = 'GET /?q=if%28score%3E60%29 HTTP/1.1\r\nCookie: [redacted]'
  const result = highlight(raw, 'if(score>')
  assert.equal(result.found, true)
  assert.deepEqual(result.segments.filter(s => s.hit), [{ text: 'if%28score%3E', hit: true }])
})
