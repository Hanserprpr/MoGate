// Loaded only on navigations. Never evaluate HTML returned by a challenged API.
(() => {
  "use strict";
  const installed = Symbol.for("mogate.challenge.browser");
  if (window[installed] || !window.fetch || !window.HTMLDialogElement ||
      !window.AbortController || !window.XMLHttpRequest) return;
  const request = window.fetch.bind(window);
  const XHR = window.XMLHttpRequest;
  const marker = "X-MoGate-Challenge";
  const origin = location.origin;
  const eligible = url => url.origin === origin && /^https?:$/.test(url.protocol) &&
    !url.username && !url.password && !url.pathname.startsWith("/__mogate_");
  const isTicket = (value, method) => /^\d+\.[a-zA-Z]+\.[\w-]+\.[\w-]+$/.test(value) &&
    value.split(".")[1] === method.toUpperCase();

  /*work*/

  // The application can override the OS theme (including while the modal
  // is open). Read the page outside our shadow tree, never its backdrop.
  function followTheme(box) {
    const system = matchMedia("(prefers-color-scheme: dark)");
    const nodes = [...new Set([document.querySelector("#app, #root, #main-outlet, #__next"),
      document.body, document.documentElement].filter(Boolean))];
    function pageTheme() {
      for (const node of nodes) {
        for (const value of [node.dataset.theme, node.dataset.bsTheme, node.dataset.colorMode,
          node.dataset.colorScheme, node.dataset.mode, ...node.classList]) {
          const match = /^(?:(?:theme|mode|scheme)[-_])?(dark|light)(?:[-_](?:theme|mode|scheme))?$/i.exec(value || "");
          if (match) return match[1].toLowerCase();
        }
      }
      const styles = nodes.map(node => getComputedStyle(node));
      for (const style of styles) {
        const scheme = style.colorScheme.replace(/\bonly\b/g,"").trim();
        if (scheme === "dark" || scheme === "light") return scheme;
      }
      for (const style of styles) {
        const rgb = /^rgba?\((\d+),\s*(\d+),\s*(\d+)(?:,\s*([\d.]+))?\)$/.exec(style.backgroundColor);
        if (rgb && (rgb[4] === undefined || Number(rgb[4]) >= .8))
          return .213*rgb[1] + .715*rgb[2] + .072*rgb[3] < 128 ? "dark" : "light";
      }
      return system.matches ? "dark" : "light";
    }
    const sync = () => { box.dataset.theme = pageTheme(); };
    const changes = new MutationObserver(sync);
    for (const node of nodes) {
      changes.observe(node,{attributes:true,attributeFilter:["class","style","data-theme","data-bs-theme",
        "data-color-mode","data-color-scheme","data-mode"]});
      node.addEventListener("transitionend",sync);
    }
    if (document.head) changes.observe(document.head,{subtree:true,childList:true,attributes:true,
      attributeFilter:["media","disabled","content"]});
    system.addEventListener("change",sync);
    document.addEventListener("load",sync,true);
    sync();
    return () => {
      changes.disconnect();
      for (const node of nodes) node.removeEventListener("transitionend",sync);
      system.removeEventListener("change",sync);
      document.removeEventListener("load",sync,true);
    };
  }

  function dialog() {
    const host = document.createElement("div");
    host.setAttribute("data-mogate-challenge", "");
    const root = host.attachShadow({mode:"open"});
    function add(parent, tag, text) {
      const el = document.createElement(tag);
      if (text) el.textContent = text;
      parent.append(el);
      return el;
    }
    const sheet = new CSSStyleSheet();
    sheet.replaceSync(`
      :host { all:initial }
      * { box-sizing:border-box }
      [hidden] { display:none!important }
      dialog {
        --ink:#0f172a; --muted:#475569; --edge:#bccbc9; --accent:#007460;
        --paper:white; --soft:#edf9f6; --danger:#b91c1c; color-scheme:light;
        width:min(400px,calc(100vw - 28px)); max-width:none; max-height:90dvh;
        margin:auto; padding:24px; overflow:auto; border:none; border-radius:16px;
        box-shadow:0 16px 55px #08142733; background:var(--paper); color:var(--ink);
        font:15px/1.55 system-ui,"PingFang SC",sans-serif; text-align:left
      }
      dialog::backdrop { background:rgba(8,18,32,.53) }
      h2 { font-size:20px; line-height:1.4; margin:0 0 8px }
      p { color:var(--muted); margin:0 0 16px }
      progress { width:100%; accent-color:var(--accent) }
      svg { display:block; background:var(--soft); width:100%; height:78px; padding:8px; border-radius:9px }
      label { display:block; margin:12px 0 6px; font-weight:500 }
      button,input { font:inherit; border-radius:8px; border:1px solid var(--edge); min-height:44px;
        padding:8px 14px; background:var(--paper); color:var(--ink) }
      input { width:100%; font-size:18px; letter-spacing:.24em }
      button { cursor:pointer; font-weight:550 }
      button[type=submit] { background:var(--accent); color:var(--paper); border-color:var(--accent) }
      button:hover:not(:disabled) { border-color:var(--accent); filter:brightness(.94) }
      button:disabled { opacity:.65; cursor:wait }
      button:focus-visible,input:focus { outline:3px solid var(--accent); outline-offset:2px }
      div { display:flex; flex-wrap:wrap; gap:10px; justify-content:flex-end; margin-top:20px }
      output { display:block; color:var(--muted); margin-top:10px; font-size:14px }
      output.error { color:var(--danger) }
      dialog[data-theme="dark"] { --paper:#111318; --ink:#f8fafc; --muted:#bcc8d6; --accent:#59dfbe;
          --soft:#1c302e; --edge:#728483; --danger:#ffa8a8; color-scheme:dark }
      @media(max-width:360px) { dialog { padding:18px } button { padding:8px 10px } }
      @media(prefers-reduced-motion:reduce) { progress:indeterminate { visibility:hidden } }
    `);
    root.adoptedStyleSheets = [sheet];
    const box = add(root,"dialog");
    box.lang = "zh-CN";
    box.setAttribute("aria-labelledby","title");
    box.setAttribute("aria-describedby","description");
    const title = add(box,"h2","正在验证浏览器");
    title.id = "title";
    add(box,"p","验证通过后将自动重试请求，当前页面和已填写的内容会保留。").id = "description";
    const bar = add(box,"progress");
    bar.setAttribute("aria-label","正在验证");
    const form = add(box,"form");
    const fields = add(form,"section");
    fields.hidden = true;
    function draw(tag, attrs) {
      const el = document.createElementNS("http://www.w3.org/2000/svg", tag);
      for (const [key,value] of Object.entries(attrs)) el.setAttribute(key,value);
      return el;
    }
    const picture = draw("svg",{viewBox:"0 0 190 56",role:"img","aria-label":"六位数字验证码",
      fill:"none",stroke:"currentColor","stroke-linecap":"round"});
    fields.append(picture);
    add(fields,"label","输入图中的 6 位数字").htmlFor = "answer";
    const input = add(fields,"input");
    Object.assign(input,{id:"answer",inputMode:"numeric",maxLength:6,autoComplete:"off",pattern:"[0-9]{6}",required:true,disabled:true});
    input.setAttribute("aria-describedby","status");
    const status = add(form,"output","正在获取验证信息…");
    status.id = "status";
    status.setAttribute("aria-live","polite");
    const actions = add(form,"div");
    const button = text => Object.assign(add(actions,"button",text),{type:"button"});
    const cancel = button("取消");
    const refresh = button("换一张");
    const submit = button("验证");
    submit.type = "submit";
    refresh.hidden = submit.hidden = true;
    (document.body || document.documentElement).append(host);
    try { box.showModal(); } catch (error) { host.remove(); throw error; }
    return {host,box,title,bar,form,fields,picture,draw,input,status,cancel,refresh,submit};
  }

  function start(ticket) {
    const ui = dialog();
    const {box,form,input,bar,status,refresh,submit,fields,title} = ui;
    const stopTheme = followTheme(box);
    const controller = new AbortController();
    const signal = controller.signal;
    let complete, challenge, busy = false;
    const job = {waiters:0, promise:new Promise(resolve => complete = resolve), finish};
    const timeout = setTimeout(() => finish(false), 300000);
    function finish(ok) {
      if (signal.aborted) return;
      clearTimeout(timeout);
      stopTheme();
      controller.abort();
      box.close();
      ui.host.remove();
      active = null;
      complete(ok);
    }
    function message(text, error = false) {
      status.textContent = text;
      status.classList.toggle("error",error);
    }
    function ready(error) {
      busy = false;
      bar.hidden = true;
      refresh.hidden = refresh.disabled = false;
      submit.hidden = input.disabled = fields.hidden;
      submit.disabled = false;
      if (error) message(error,true);
      if (fields.hidden) {
        title.textContent = "验证未完成";
        refresh.textContent = "重新验证";
        refresh.focus();
      } else {
        input.focus();
        input.select();
      }
    }
    async function post(path, headers, body) {
      const timer = new AbortController();
      const stop = () => timer.abort();
      const limit = setTimeout(stop, 15000);
      signal.addEventListener("abort",stop,{once:true});
      try {
        const response = await request(origin + path, {method:"POST",headers,body,
          credentials:"same-origin",mode:"same-origin",cache:"no-store",redirect:"error",signal:timer.signal});
        if (response.status === 204 && !body) return null;
        if (!response.ok) throw new Error(response.status === 403 ?
          (body && !fields.hidden ? "验证码错误或已过期，请重试或换一张。" : "验证已过期，请取消后重试原操作。") :
          "暂时无法验证，请稍后重试。");
        return await response.json();
      } finally {
        clearTimeout(limit);
        signal.removeEventListener("abort",stop);
      }
    }
    async function run(answer) {
      if (busy || signal.aborted) return;
      busy = true;
      refresh.disabled = submit.disabled = input.disabled = true;
      bar.hidden = false;
      try {
        let path, data;
        if (answer === undefined) {
          message("正在获取验证信息…");
          challenge = await post("/__mogate_challenge/prompt",{[marker]:ticket});
          if (signal.aborted) return;
          if (challenge === null) return finish(true);
          if (challenge.digits) {
            const [a,b,c,d] = challenge.noise;
            ui.picture.replaceChildren(ui.draw("path",{d:challenge.digits,"stroke-width":3.5}),
              ui.draw("path",{d:`M3 ${a} Q95 0 187 ${b} M3 ${c} Q95 56 187 ${d}`,"stroke-width":1.5,opacity:.42}));
            title.textContent = "请完成人机验证";
            refresh.textContent = "换一张";
            fields.hidden = false;
            input.value = "";
            message("验证码 5 分钟内有效。");
            return ready();
          }
          if (!globalThis.crypto?.subtle || !navigator.cookieEnabled)
            return ready("请使用 HTTPS 访问并允许网站使用 Cookie。");
          title.textContent = "正在验证浏览器";
          message("浏览器正在自动计算，请稍候。");
          const nonce = await solveWork(challenge.token,challenge.difficulty,() => {},signal);
          path = "/__mogate_pow/verify";
          data = {token:challenge.token,nonce};
        } else {
          path = "/__mogate_captcha/verify";
          data = {token:challenge.token,answer};
        }
        if (signal.aborted) return;
        message("正在核验结果…");
        const result = await post(path,{"Content-Type":"application/json"},JSON.stringify(data));
        if (result?.ok !== true) return ready("验证未完成，请重试。");
        finish(true);
      } catch (err) {
        if (!signal.aborted) ready(err.constructor === Error ? err.message : "网络异常，请检查连接后重试。");
      }
    }
    ui.cancel.onclick = box.oncancel = box.onclose = () => finish(false);
    refresh.onclick = () => run();
    form.onsubmit = e => { e.preventDefault(); if (!fields.hidden) run(input.value); };
    run();
    return job;
  }

  let active;
  window.addEventListener("pagehide",() => active?.finish(false));
  function verify(ticket, signal) {
    if (signal.aborted) return Promise.resolve(false);
    try { active ||= start(ticket); } catch { return Promise.resolve(false); }
    const job = active;
    job.waiters++;
    return new Promise(resolve => {
      function cancel() {
        if (--job.waiters === 0) job.finish(false);
        resolve(false);
      }
      signal.addEventListener("abort",cancel,{once:true});
      job.promise.then(ok => {
        signal.removeEventListener("abort",cancel);
        resolve(ok && !signal.aborted);
      });
    });
  }

  // Retain only a bounded, reproducible body. Don't tee an arbitrary stream
  // or keep a second copy of a large upload until its response arrives.
  const limit = 1024 * 1024;
  function snapshot(body) {
    if (body == null) return null;
    if (typeof body === "string") return body.length <= limit ? body : undefined;
    if (body instanceof Blob) return body.size <= limit ? body : undefined;
    if (body instanceof URLSearchParams) {
      if (body.toString().length <= limit) return new URLSearchParams(body);
    } else if (body instanceof FormData) {
      const copy = new FormData();
      let size = 0;
      for (const [key,value] of body) {
        size += key.length + (typeof value === "string" ? value.length : value.size);
        if (size > limit) return;
        copy.append(key,value);
      }
      return copy;
    } else if (body instanceof ArrayBuffer && body.byteLength <= limit) {
      return body.slice(0);
    } else if (ArrayBuffer.isView(body) && body.byteLength <= limit) {
      return new Uint8Array(body.buffer,body.byteOffset,body.byteLength).slice();
    }
  }

  window.fetch = async function fetch(input, init) {
    const incoming = input instanceof Request;
    const url = new URL(incoming ? input.url : input,document.baseURI);
    // Only the explicit, bodyless same-origin room recovery may open a
    // prompt. Never retry ordinary heartbeats or queue polls.
    const recovery = url.origin === origin && url.pathname === "/__mogate_wr/heartbeat" &&
      !url.search && !url.username && !url.password && init?.method === "POST" &&
      init.body == null && init.headers?.["X-MoGate-Recover"] === "1" &&
      init.headers?.["X-MoGate-Presence"] === "1";
    if ((!eligible(url) && !recovery) || init?.credentials === "omit" || init?.mode === "no-cors" ||
        (incoming && input.body && init?.body == null) || snapshot(init?.body) === undefined)
      return request(input,init);
    const original = new Request(input,init);
    if (original.credentials === "omit" || original.mode === "no-cors") return request(original);
    const retry = original.clone();
    const response = await request(original);
    const ticket = response.headers.get(marker);
    if (response.status !== 429 || response.redirected || !isTicket(ticket,original.method)) return response;
    const ok = await verify(ticket,original.signal);
    if (original.signal.aborted) throw original.signal.reason;
    if (!ok) return response;
    response.body?.cancel().catch(() => {});
    return request(retry);
  };

  // Keep the native instance, upload target and application listeners. Hold
  // only a marked 429, starting at HEADERS_RECEIVED (before jQuery/axios see
  // it), then reopen the same instance once or deliver the final 429.
  const records = new WeakMap();
  function complete(xhr, kind) {
    xhr.dispatchEvent(new Event("readystatechange"));
    xhr.dispatchEvent(new ProgressEvent(kind));
    xhr.dispatchEvent(new ProgressEvent("loadend"));
  }
  async function resume(xhr, state) {
    const ok = await verify(state.ticket,state.controller.signal);
    if (records.get(xhr) !== state) return;
    records.delete(xhr);
    clearTimeout(state.timer);
    if (!ok) return complete(xhr,"load");
    try {
      XHR.prototype.open.call(xhr,state.method,state.url,true);
      xhr.withCredentials = state.credentials;
      xhr.responseType = state.type;
      if (state.mime) xhr.overrideMimeType(state.mime);
      for (const [key,value] of state.headers) xhr.setRequestHeader(key,value);
      if (state.deadline) xhr.timeout = Math.max(1,state.deadline - performance.now());
      XHR.prototype.send.call(xhr,state.body);
    } catch {
      complete(xhr,"error");
    }
  }
  function forget(xhr) {
    const state = records.get(xhr);
    records.delete(xhr);
    if (state) {
      clearTimeout(state.timer);
      state.controller?.abort();
    }
    return state;
  }
  function intercept(event) {
    const state = records.get(this);
    if (!state || !state.sent) return;
    if (!state.ticket && event.type === "readystatechange" && this.readyState === 2) {
      if (this.status !== 429 || this.responseURL !== state.url) return void forget(this);
      const ticket = this.getResponseHeader(marker);
      if (!isTicket(ticket,state.method)) return void forget(this);
      state.ticket = ticket;
    }
    if (!state.ticket) {
      if (event.type === "loadend") forget(this);
      return;
    }
    if (["abort","timeout","error"].includes(event.type)) {
      forget(this);
      return;
    }
    event.stopImmediatePropagation();
    if (event.type === "loadend") {
      state.controller = new AbortController();
      state.type = this.responseType;
      state.credentials = this.withCredentials;
      if (state.deadline) state.timer = setTimeout(() => {
        forget(this);
        XHR.prototype.abort.call(this);
        complete(this,"timeout");
      },Math.max(0,state.deadline - performance.now()));
      resume(this,state);
    }
  }
  window.XMLHttpRequest = class XMLHttpRequest extends XHR {
    constructor() {
      super();
      for (const name of ["readystatechange","progress","load","loadend","abort","timeout","error"])
        this.addEventListener(name,intercept,true);
    }
    open(method,url,async = true,...auth) {
      forget(this);
      const target = new URL(url,document.baseURI);
      target.hash = "";
      if (async && auth.every(v => v == null) && eligible(target))
        records.set(this,{method:String(method),url:target.href,headers:[]});
      return super.open(method,url,async,...auth);
    }
    setRequestHeader(key,value) {
      super.setRequestHeader(key,value);
      records.get(this)?.headers.push([String(key),String(value)]);
    }
    overrideMimeType(mime) {
      super.overrideMimeType(mime);
      const state = records.get(this);
      if (state) state.mime = String(mime);
    }
    send(body) {
      const state = records.get(this);
      if (state && !state.sent) {
        state.body = snapshot(body);
        if (state.body === undefined) forget(this);
        else {
          state.sent = true;
          if (this.timeout) state.deadline = performance.now() + this.timeout;
        }
      }
      return super.send(body);
    }
    abort() {
      const state = forget(this);
      super.abort();
      if (state?.controller) complete(this,"abort");
    }
  };
  window[installed] = true;
})();
