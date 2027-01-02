// Съёмка семи состояний «Потока» в 1920×1080 и проверка переполнений.
import { chromium } from 'playwright';
const base = new URL('../qah.html', import.meta.url).href;
const states = ['desk', 'menu', 'cmd', 'curtain', 'stage', 'spaces', 'chat'];
const browser = await chromium.launch({ args: ['--force-device-scale-factor=1', '--allow-file-access-from-files'] });
const page = await browser.newPage({ viewport: { width: 1920, height: 1080 }, deviceScaleFactor: 1 });
const errors = [];
page.on('console', m => { if (m.type() === 'error') errors.push(m.text()); });
page.on('pageerror', e => errors.push(String(e)));
await page.goto(base + '?capture=1');
await page.evaluate(() => document.fonts.ready);
await page.waitForTimeout(350);
const report = {};
for (let i = 0; i < states.length; i++) {
  const st = states[i];
  await page.evaluate(s => window.qah.setState(s), st);
  await page.waitForTimeout(st === 'desk' ? 250 : 800);
  const n = String(i + 1).padStart(2, '0');
  await page.locator('#stage').screenshot({ path: new URL(`../shots/qah-${n}.png`, import.meta.url).pathname });
  report[st] = await page.evaluate(() => {
    const out = {};
    const sel = {
      cap: '.cap', app: '.app', ribbon: '.ribbon', peek: '.peek', dlg: '.dlg',
      curtain: '.curtain', chat: '.chat', stageview: '.stageview', spaces: '.spaces', cmd: '.cmd'
    };
    for (const [k, s] of Object.entries(sel)) {
      const el = document.querySelector(s);
      if (!el) continue;
      const cs = getComputedStyle(el);
      if (cs.display === 'none' || cs.visibility === 'hidden') continue;
      const r = el.getBoundingClientRect();
      if (r.width < 2 || r.height < 2) continue;
      let clipped = [];
      el.querySelectorAll('*').forEach(c => {
        const cr = c.getBoundingClientRect();
        if (cr.width > 2 && cr.height > 2 && (cr.left < r.left - 1 || cr.right > r.right + 1 || cr.top < r.top - 1 || cr.bottom > r.bottom + 1)) {
          if (c.closest('.sheet, .mock, .m-win, .wincard__mock, .stageview')) return;
          const ccs = getComputedStyle(c);
          if (ccs.position === 'fixed' || ccs.position === 'absolute') return;
          clipped.push((c.className && String(c.className).slice(0, 28) || c.tagName) + ':' + Math.round(cr.right - r.right) + ',' + Math.round(cr.bottom - r.bottom));
        }
      });
      out[k] = { x: Math.round(r.x), y: Math.round(r.y), w: Math.round(r.width), h: Math.round(r.height), sw: el.scrollWidth, sh: el.scrollHeight, cw: el.clientWidth, ch: el.clientHeight, clipped: clipped.slice(0, 6) };
    }
    return out;
  });
}
console.log(JSON.stringify(report, null, 1));
console.log('errors', JSON.stringify(errors));
await browser.close();
