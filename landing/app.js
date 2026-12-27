'use strict';

const theme = document.querySelector('#theme');
const root = document.documentElement;
function applyTheme(light) {
  root.dataset.theme = light ? 'light' : 'dark';
  theme.setAttribute('aria-label', light ? '切换到深色主题' : '切换到浅色主题');
  theme.querySelector('use').setAttribute('href', light ? '#moon' : '#sun');
}
applyTheme(root.dataset.theme === 'light');
theme.addEventListener('click', () => {
  applyTheme(root.dataset.theme !== 'light');
  try { localStorage.setItem('mogate-theme', root.dataset.theme); } catch {}
});

const menu = document.querySelector('#mobile-menu');
const navigation = document.querySelector('#links');
function openMenu(open) {
  menu.setAttribute('aria-expanded', String(open));
  navigation.classList.toggle('open', open);
}
document.addEventListener('click', event => {
  const opening = menu.contains(event.target) && menu.getAttribute('aria-expanded') !== 'true';
  openMenu(opening);
  if (opening && event.detail === 0) navigation.querySelector('a').focus();
});
document.addEventListener('focusin', event => {
  if (!navigation.contains(event.target) && !menu.contains(event.target)) openMenu(false);
});

document.querySelectorAll('[role=tablist]').forEach(list => {
  const tabs = [...list.querySelectorAll('[role=tab]')];
  function activate(tab) {
    tabs.forEach(item => {
      const active = item === tab;
      item.setAttribute('aria-selected', String(active));
      item.tabIndex = active ? 0 : -1;
      document.getElementById(item.getAttribute('aria-controls')).hidden = !active;
    });
    tab.focus({ preventScroll: true });
  }
  tabs.forEach((tab, index) => {
    tab.addEventListener('click', () => activate(tab));
    tab.addEventListener('keydown', event => {
      const destination = {
        ArrowRight: (index + 1) % tabs.length,
        ArrowLeft: (index + tabs.length - 1) % tabs.length,
        Home: 0, End: tabs.length - 1
      }[event.key];
      if (destination === undefined) return;
      event.preventDefault();
      activate(tabs[destination]);
    });
  });
});

const notice = document.querySelector('#notice');
let noticeTimer;
function announce(message) {
  clearTimeout(noticeTimer);
  notice.textContent = message;
  noticeTimer = setTimeout(() => { notice.textContent = ''; }, 3600);
}

document.querySelectorAll('.command').forEach(command => {
  const code = command.querySelector('code');
  const button = document.createElement('button');
  button.innerHTML = '<svg aria-hidden="true"><use href="#copy"/></svg><span>复制</span>';
  button.setAttribute('aria-label', '复制命令');
  command.append(button);
  let timer;
  button.addEventListener('click', async () => {
    const value = code.textContent;
    try {
      await navigator.clipboard.writeText(value);
    } catch {
      const range = document.createRange();
      range.selectNodeContents(code);
      const selection = window.getSelection();
      selection.removeAllRanges();
      selection.addRange(range);
      try {
        if (!document.execCommand('copy')) throw new Error();
        selection.removeAllRanges();
      } catch {
        announce('已选中命令，请使用系统复制功能。');
        return;
      }
    }
    clearTimeout(timer);
    button.querySelector('use').setAttribute('href', '#ok');
    button.querySelector('span').textContent = '已复制';
    const placeholders = ['YOUR_GITHUB_USER', 'mirror.example.org'].filter(item => value.includes(item));
    announce(placeholders.length ? '已复制，请先替换 ' + placeholders.join(' 和 ') + '。' : '命令已复制');
    timer = setTimeout(() => {
      button.querySelector('use').setAttribute('href', '#copy');
      button.querySelector('span').textContent = '复制';
    }, 2200);
  });
});

const expand = document.querySelector('#expand-preview');
const preview = document.querySelector('.showcase');
function enlarge(on) {
  preview.classList.toggle('expanded', on);
  expand.setAttribute('aria-pressed', String(on));
  expand.setAttribute('aria-label', on ? '退出放大预览' : '放大预览');
  document.querySelectorAll('header, footer, .skip, main > section:not(.showcase)').forEach(el => {
    el.inert = on;
  });
  if (on) preview.scrollTop = 0;
  expand.focus({ preventScroll: true });
}
expand.addEventListener('click', () => enlarge(!preview.classList.contains('expanded')));
document.addEventListener('keydown', event => {
  if (event.key !== 'Escape') return;
  if (preview.classList.contains('expanded')) enlarge(false);
  if (menu.getAttribute('aria-expanded') === 'true') {
    openMenu(false);
    menu.focus();
  }
});

const summaries = [
  '检测每个请求，记录并拦截命中防护规则的流量。',
  '只记录命中的请求，不拦截。适合上线前评估误报。',
  '仅放行白名单访客，其他请求返回 503 维护页面。',
  '请求直接转发到上游，不经过防护引擎检测。'
];
const modes = document.querySelectorAll('.modes button');
modes.forEach((button, index) => button.addEventListener('click', () => {
  modes.forEach(item => item.setAttribute('aria-pressed', String(item === button)));
  document.querySelector('#mode-summary').textContent = summaries[index];
}));

const challenge = document.querySelector('#challenge');
challenge.addEventListener('click', () => {
  const on = challenge.getAttribute('aria-checked') !== 'true';
  challenge.setAttribute('aria-checked', String(on));
  document.querySelector('#challenge-summary').textContent = on
    ? '已开启全站验证。未持有通行 Cookie 的访客须先完成 PoW 算力验证。'
    : '按规则触发人机验证，正常访客直接访问站点。';
});
