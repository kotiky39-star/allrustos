// Проверка перехода «лента → сцена → лента» в qah.html.
// Запуск: node tools/check-qah-transition.mjs
import { chromium } from 'playwright';

const url = new URL('../qah.html', import.meta.url).href;
const browser = await chromium.launch({ args: ['--force-device-scale-factor=1', '--allow-file-access-from-files'] });
const page = await browser.newPage({ viewport: { width: 1920, height: 1080 }, deviceScaleFactor: 1 });
const errors = [];
page.on('console', m => { if (m.type() === 'error') errors.push(m.text()); });
page.on('pageerror', e => errors.push(String(e)));

const snap = () => page.evaluate(() => {
  const read = s => {
    const el = document.querySelector(s);
    const cs = getComputedStyle(el);
    const r = el.getBoundingClientRect();
    return {
      opacity: +(+cs.opacity).toFixed(3),
      x: +r.x.toFixed(1), y: +r.y.toFixed(1), w: +r.width.toFixed(1), h: +r.height.toFixed(1),
      bottom: +r.bottom.toFixed(1), z: cs.zIndex, pe: cs.pointerEvents, transform: cs.transform,
    };
  };
  return {
    state: window.qah.state,
    body: document.body.className,
    hash: location.hash,
    ribbon: read('.ribbon'),
    stage: read('.stageview'),
    transport: read('.st-transport'),
    clock: read('.st-clock'),
  };
});

// Ставит все текущие CSS-переходы на метку времени и замораживает их.
const freezeAt = ms => page.evaluate(async ms => {
  await new Promise(r => requestAnimationFrame(() => requestAnimationFrame(r)));
  const anims = document.getAnimations();
  for (const a of anims) { a.pause(); a.currentTime = ms; }
  await new Promise(r => requestAnimationFrame(r));
  return anims.length;
}, ms);

const settle = async () => {
  await page.waitForTimeout(40);
  await page.waitForFunction(() => document.getAnimations().every(a =>
    a.playState !== 'running' || !Number.isFinite(a.effect.getComputedTiming().endTime)), null, { timeout: 6000 });
  await page.waitForTimeout(40);
};
const resume = async () => {
  await page.evaluate(() => { for (const a of document.getAnimations()) a.play(); });
  await settle();
};

const checks = [];
const check = (name, ok, detail = '') => {
  checks.push({ name, ok, detail });
  console.log((ok ? 'ok   ' : 'FAIL ') + name + (detail ? ' — ' + detail : ''));
};
const near = (v, target, tol) => Math.abs(v - target) <= tol;

await page.goto(url + '#desk');
await page.evaluate(() => document.fonts.ready);
await page.evaluate(() => window.qah.player.setIdleDelay(600000));
await settle();

const desk = await snap();
check('исходное состояние — стол', desk.state === 'desk' && desk.hash === '#desk');
check('лента на месте: 793.5×60, низ 1062', near(desk.ribbon.w, 793.5, 0.6) && near(desk.ribbon.h, 60, 0.6) && near(desk.ribbon.bottom, 1062, 0.6),
  `${desk.ribbon.w}×${desk.ribbon.h}, bottom ${desk.ribbon.bottom}`);
check('сцена скрыта до нажатия', desk.stage.opacity === 0);

// Клик по play в ленте.
await page.click('.rb-play');
const started = await snap();
check('клик по play переключает на сцену и hash #stage', started.state === 'stage' && started.hash === '#stage', `${started.state}, ${started.hash}`);

const midCount = await freezeAt(280);
const mid = await snap();
check('в середине перехода лента уже стала капсулой 940×74', mid.ribbon.w > 915 && mid.ribbon.w < 941 && mid.ribbon.h > 72 && mid.ribbon.h < 75,
  `${mid.ribbon.w}×${mid.ribbon.h}, низ ${mid.ribbon.bottom}`);
check('лента ещё видима и лежит поверх сцены', mid.ribbon.opacity > 0.25 && +mid.ribbon.z > +mid.stage.z,
  `opacity ${mid.ribbon.opacity}, z ${mid.ribbon.z} > ${mid.stage.z}`);
check('сцена проявляется синхронно', mid.stage.opacity > 0.85, `opacity ${mid.stage.opacity}`);
check('транспорт-капсула уже проступает под лентой', mid.transport.opacity > 0.35, `opacity ${mid.transport.opacity}`);
check('CSS-переходы реально запущены', midCount >= 8, `${midCount} анимаций`);

await resume();
const settled = await snap();
check('после перехода лента скрыта и не ловит клики', settled.ribbon.opacity === 0 && settled.ribbon.pe === 'none',
  `opacity ${settled.ribbon.opacity}, pointer-events ${settled.ribbon.pe}`);
const scale = settled.stage.transform === 'none' ? 1 : Number(settled.stage.transform.match(/matrix\(([^,]+)/)?.[1] ?? 1);
check('сцена полностью проявилась', settled.stage.opacity === 1 && near(scale, 1, 0.001) && settled.stage.pe === 'auto',
  `opacity ${settled.stage.opacity}, scale ${scale}, pointer-events ${settled.stage.pe}`);
check('транспорт-капсула 940×74 на месте', near(settled.transport.w, 940, 0.6) && near(settled.transport.h, 74, 0.6) && near(settled.transport.bottom, 1054, 0.6) && settled.transport.opacity === 1,
  `${settled.transport.w}×${settled.transport.h}, bottom ${settled.transport.bottom}, opacity ${settled.transport.opacity}`);
check('контент сцены виден', settled.clock.opacity === 1);

// Обратный переход кнопкой «Свернуть сцену».
await page.click('.st-exit');
await freezeAt(140);
const backMid = await snap();
check('обратный переход: капсула сжимается обратно в ленту', backMid.ribbon.w > 800 && backMid.ribbon.w < 930 && backMid.ribbon.opacity > 0.2,
  `${backMid.ribbon.w}×${backMid.ribbon.h}, opacity ${backMid.ribbon.opacity}`);
check('обратный переход: сцена ещё растворяется', backMid.stage.opacity > 0 && backMid.stage.opacity < 1, `opacity ${backMid.stage.opacity}`);
await resume();
const back = await snap();
check('после возврата — стол и прежняя лента 793.5×60', back.state === 'desk' && near(back.ribbon.w, 793.5, 0.6) && near(back.ribbon.h, 60, 0.6) && back.ribbon.opacity === 1,
  `${back.state}, ${back.ribbon.w}×${back.ribbon.h}, opacity ${back.ribbon.opacity}`);
check('сцена снова скрыта', back.stage.opacity === 0);

// Выход по Esc и вход клавишей 5.
await page.click('.rb-play');
await settle();
await page.keyboard.press('Escape');
await settle();
const esc = await snap();
check('Esc сворачивает сцену', esc.state === 'desk' && esc.ribbon.opacity === 1 && esc.stage.opacity === 0,
  `${esc.state}, лента ${esc.ribbon.opacity}, сцена ${esc.stage.opacity}`);
await page.keyboard.press('?');
await settle();
await page.keyboard.press('5');
await settle();
const hotkey = await snap();
check('панель ? и клавиша 5 открывают сцену тем же переходом', hotkey.state === 'stage' && hotkey.transport.opacity === 1 && hotkey.ribbon.opacity === 0,
  `${hotkey.state}, транспорт ${hotkey.transport.opacity}, лента ${hotkey.ribbon.opacity}, ${hotkey.ribbon.w}×${hotkey.ribbon.h}`);
await page.keyboard.press('Escape');
await settle();
const afterDemoEsc = await snap();
check('Esc сначала закрывает панель сценариев, оставляя сцену', afterDemoEsc.state === 'stage' && !(await page.evaluate(() => window.qah.demoOpen)),
  `${afterDemoEsc.state}, панель ${await page.evaluate(() => window.qah.demoOpen)}`);
await page.keyboard.press('Escape');
await settle();

check('ошибок в консоли нет', errors.length === 0, errors.join('; '));
await browser.close();

const failed = checks.filter(c => !c.ok);
if (failed.length) {
  console.error(`\nПровалено проверок: ${failed.length} из ${checks.length}`);
  process.exit(1);
}
console.log(`\nВсе проверки пройдены: ${checks.length}`);
