const { chromium } = require(process.env.MOGATE_PLAYWRIGHT)
const assert = require('node:assert/strict')

async function test(browser) {
  const ctx = await browser.newContext()
  const url = process.argv[2]
  const heartbeat = '/__mogate_wr/heartbeat'
  const check = (p, code, recovery = false) => p.waitForResponse(r =>
    r.url().endsWith(heartbeat) && r.status() === code &&
    !!r.request().headers()['x-mogate-recover'] === recovery, {timeout: 13000})
  const tabs = []
  for (const answer of ['答题中', '第二个标签页']) {
    const page = await ctx.newPage()
    page.on('response', r => console.log(answer, r.request().headers()['x-mogate-recover'] ? 'recover' : r.request().method(), r.url(), r.status()))
    page.on('pageerror', e => { throw e })
    await Promise.all([check(page, 204), page.goto(url)])
    await page.check('input')
    await page.fill('textarea', answer)
    await page.evaluate(() => document.querySelector('textarea').setSelectionRange(1, 2))
    tabs.push({page, answer})
  }

  // Drop only the cookie. The abandoned slot remains occupied on the server
  // until it expires. Both tabs must share a single FIFO ticket.
  const first = tabs[0].page
  const joined = check(first, 202, true)
  const resumed = tabs.map(({page}) => check(page, 204))
  await ctx.clearCookies({name:'__mogate_wr_pass'})
  await first.evaluate(() => window.dispatchEvent(new Event('online')))
  await joined
  await Promise.all(resumed)
  for (const {page, answer} of tabs) {
    assert.equal(await page.inputValue('textarea'), answer)
    assert.equal(await page.isChecked('input'), true)
    assert.deepEqual(await page.evaluate(() => {
      const el = document.querySelector('textarea')
      return [el === document.activeElement, el.selectionStart, el.selectionEnd]
    }), [true, 1, 2])
  }

  // A restored page is offline when it becomes visible. Reconnect after
  // the old lease expires, this time with a free slot.
  await tabs[1].page.close()
  await first.evaluate(() => window.dispatchEvent(new Event('pagehide')))
  await ctx.setOffline(true)
  await new Promise(resolve => setTimeout(resolve, 6500))
  await Promise.all([first.waitForEvent('requestfailed', r => r.url().endsWith(heartbeat)),
    first.evaluate(() => window.dispatchEvent(new PageTransitionEvent('pageshow', {persisted:true})))])
  await Promise.all([check(first, 204, true), check(first, 204), ctx.setOffline(false)])
  assert.equal(await first.inputValue('textarea'), tabs[0].answer)
  assert.equal(await first.isChecked('input'), true)
}

;(async () => {
  const browser = await chromium.launch({executablePath: process.env.MOGATE_CHROMIUM})
  try { await test(browser) } finally { await browser.close() }
})().catch(err => { console.error(err); process.exitCode = 1 })
