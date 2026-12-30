const { chromium } = require(process.env.MOGATE_PLAYWRIGHT)
const assert = require('node:assert/strict')

;(async () => {
  const browser = await chromium.launch({executablePath: process.env.MOGATE_CHROMIUM})
  try {
    const page = await browser.newPage()
    const url = process.argv[2]
    const responses = []
    page.on('response', r => responses.push([new URL(r.url()).pathname, r.status()]))
    page.on('pageerror', err => console.error(err))
    const confirmed = () => page.waitForResponse(r => r.url().endsWith('/__mogate_wr/heartbeat') &&
      r.status() === 204 && !r.request().headers()['x-mogate-recover'], {timeout: 12000})
    await Promise.all([confirmed(), page.goto(url)])
    assert.deepEqual(responses.filter(([p]) => p === '/quiz').map(([,s]) => s), [429, 200])
    await page.fill('textarea', '保留作答')
    await page.context().clearCookies({name:'__mogate_pow_pass'})
    await Promise.all([confirmed(), page.evaluate(() => window.dispatchEvent(new Event('online')))])
    assert.deepEqual(responses.filter(([p]) => p === '/__mogate_wr/heartbeat').map(([,s]) => s),
      [204, 409, 429, 204, 204])
    assert.equal(await page.inputValue('textarea'), '保留作答')
  } finally {
    await browser.close()
  }
})().catch(err => { console.error(err); process.exitCode = 1 })
