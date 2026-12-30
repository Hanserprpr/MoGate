const {chromium} = require(process.env.MOGATE_PLAYWRIGHT)
const assert = require('node:assert/strict')
const [url, mode] = process.argv.slice(2)
async function test(browser) {
  const page = await browser.newPage(mode==='captcha' ? {viewport:{width:320,height:568}, colorScheme:'dark'} : {})
  page.setDefaultTimeout(6500)
  const errors = []
  page.on('pageerror', e => errors.push(String(e)))
  page.on('console', msg => { if(msg.type()==='error') console.log(msg.text()) })
  let prompts = 0, checks = 0
  page.on('request', r => {
    if (r.url().endsWith('/prompt')) prompts++
    if (r.url().endsWith('/verify')) checks++
  })
  await page.goto(url)
  await page.fill('textarea','未提交的回复')
  await page.evaluate(() => {
    window.xhr = (write=false,timeout=0) => new Promise(resolve => {
      const x = window.x = new EarlyXHR()
      const results = []
      x.open(write?'POST':'GET',write?'/api/save?id=1':'/notifications?limit=30')
      x.setRequestHeader('X-Test','kept')
      x.timeout = timeout
      if (!write) x.responseType = 'json'
      x.onreadystatechange = () => { if (x.readyState===4) results.push(x.status) }
      for (const event of ['abort','error','timeout','load']) x.addEventListener(event,() => results.push(event))
      x.onloadend = () => resolve([results,x.response])
      x.send(write?'draft':null)
    })
    window.save = signal => earlyFetch('/api/save?id=1',{method:'POST',body:'draft',headers:{'X-Test':'kept'},signal})
  })
  assert.deepEqual(await page.evaluate(async () => {
    const r = await fetch('/limit')
    return [r.status,r.headers.has('X-MoGate-Challenge')]
  }),[429,false])
  assert.equal(await page.evaluate(async () => (await fetch('/redirect',{method:'POST'})).status),429)
  assert.equal(await page.evaluate(() => new Promise(resolve => {
    const x = new XMLHttpRequest()
    x.open('POST','/redirect')
    x.onload = () => resolve(x.status)
    x.send()
  })),429)
  assert.equal(prompts,0)
  assert.deepEqual(await page.evaluate(() => xhr()),[[200,'load'],{ok:true}])
  const box = page.getByRole('dialog')
  if (mode==='pow') {
    let release
    const gate = new Promise(r => release=r)
    await page.route('**/__mogate_pow/verify',async route => {await gate; await route.continue()})
    const proof = page.waitForRequest('**/__mogate_pow/verify')
    await page.evaluate(() => {
      window.done = Promise.all([xhr(),xhr(true),save().then(r=>r.text())])
    })
    await box.waitFor()
    assert.equal(await box.count(),1)
    const theme = () => box.evaluate(el=>getComputedStyle(el).colorScheme)
    assert.equal(await theme(),'light')
    await page.evaluate(()=>document.documentElement.dataset.theme='dark')
    assert.equal(await theme(),'dark')
    await page.evaluate(()=>document.documentElement.dataset.theme='light')
    assert.equal(await theme(),'light')
    await proof
    if (process.env.MOGATE_PROMPT_SCREEN) await page.screenshot({path:process.env.MOGATE_PROMPT_SCREEN+'pow.png'})
    release()
    assert.deepEqual(await page.evaluate(()=>window.done),[[[200,'load'],{ok:true}],[[200,'load'],'saved'],'saved'])
    assert.equal(prompts,1)
    assert.equal(checks,1)
    // Even a reported success without a cookie cannot loop.
    await page.context().clearCookies()
    await page.route('**/__mogate_pow/verify',route=>route.fulfill({json:{ok:true}}))
    assert.equal(await page.evaluate(async()=> (await save()).status),429)
    assert.equal(prompts,2)
  } else {
    await page.evaluate(()=> {window.done=xhr()})
    const field = page.getByLabel('输入图中的 6 位数字')
    await field.waitFor()
    assert.equal(await box.evaluate(el=>el.scrollWidth<=el.clientWidth),true)
    const theme = () => box.evaluate(el=>getComputedStyle(el).colorScheme)
    assert.equal(await theme(),'dark')
    await page.evaluate(()=>document.body.classList.add('light-mode'))
    assert.equal(await theme(),'light')
    await page.evaluate(()=>{document.body.classList.remove('light-mode');document.body.style.backgroundColor='#fafafa'})
    assert.equal(await theme(),'light')
    await page.evaluate(()=>document.body.style.backgroundColor='#16181c')
    assert.equal(await theme(),'dark')
    if (process.env.MOGATE_PROMPT_SCREEN) await page.screenshot({path:process.env.MOGATE_PROMPT_SCREEN+'captcha.png'})
    await page.route('**/__mogate_captcha/verify',route=>route.fulfill({status:403}))
    await field.fill('000000')
    await page.getByRole('button',{name:'验证',exact:true}).click()
    await page.getByText('验证码错误',{exact:false}).waitFor()
    await page.getByRole('button',{name:'换一张'}).click()
    await page.waitForFunction(()=>document.querySelector('[data-mogate-challenge]').shadowRoot.querySelector('input').value==='')
    assert.equal(prompts,2)
    await page.keyboard.press('Escape')
    assert.deepEqual(await page.evaluate(()=>window.done),[[429,'load'],null])
    await page.evaluate(()=> {window.done=xhr(true)})
    await field.waitFor()
    await page.evaluate(()=>x.abort())
    assert.ok((await page.evaluate(()=>window.done))[0].includes('abort'))
    await box.waitFor({state:'detached'})
    await page.evaluate(()=> {window.ctrl=new AbortController();window.done=save(ctrl.signal).catch(e=>e.name)})
    await field.waitFor()
    await page.evaluate(()=>ctrl.abort())
    assert.equal(await page.evaluate(()=>window.done),'AbortError')
    await box.waitFor({state:'detached'})
    assert.ok((await page.evaluate(()=>xhr(true,500)))[0].includes('timeout'))
  }
  await box.waitFor({state:'detached'})
  assert.equal(await page.inputValue('textarea'),'未提交的回复')
  assert.equal(await page.evaluate(()=>document.activeElement.tagName),'TEXTAREA')
  assert.deepEqual(errors,[])
}
;(async()=>{
  const browser = await chromium.launch()
  try { await test(browser) } finally { await browser.close() }
})().catch(e=>{console.error(e);process.exitCode=1})
