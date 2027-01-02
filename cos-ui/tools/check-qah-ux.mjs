// Функциональная проверка живого прототипа «Поток»: лента, сцена, история,
// командная строка, потоки, диалог и доступность.
// Запуск: node tools/check-qah-ux.mjs
import { chromium } from 'playwright';

const url = new URL('../qah.html', import.meta.url).href;
const browser = await chromium.launch({ args: ['--force-device-scale-factor=1', '--allow-file-access-from-files'] });
const page = await browser.newPage({ viewport: { width: 1920, height: 1080 }, deviceScaleFactor: 1 });
const errors = [];
page.on('console', m => { if (m.type() === 'error') errors.push(m.text()); });
page.on('pageerror', e => errors.push(String(e)));

const checks = [];
const check = (name, ok, detail = '') => {
  checks.push({ name, ok, detail });
  console.log((ok ? 'ok   ' : 'FAIL ') + name + (detail ? ' — ' + detail : ''));
};
const near = (v, t, tol) => Math.abs(v - t) <= tol;

const settle = async () => {
  await page.waitForTimeout(50);
  await page.waitForFunction(() => document.getAnimations().every(a =>
    a.playState !== 'running' || !Number.isFinite(a.effect.getComputedTiming().endTime)), null, { timeout: 7000 });
  await page.waitForTimeout(90);
};
const state = () => page.evaluate(() => window.qah.state);
const flow = () => page.evaluate(() => window.qah.flow);
const desk = async () => {
  await page.goto(url + '#desk');
  await page.reload();
  await page.evaluate(() => document.fonts.ready);
  await page.evaluate(() => window.qah.player.setIdleDelay(600000));
  await settle();
};
const focusOn = sel => page.evaluate(s => {
  const a = document.activeElement;
  return !!a && a.matches(s);
}, sel);
const stageOpen = async () => {
  await page.click('.rb-play');
  await settle();
  await page.evaluate(() => window.qah.player.setIdleDelay(600000));
  await page.evaluate(() => document.querySelector('.stageview').focus());
};

await desk();

/* ── 1. Стол, лента, подсказки, часы ───────────────────── */
{
  check('старт: стол и hash #desk', await state() === 'desk' && await page.evaluate(() => location.hash) === '#desk');
  const rb = await page.locator('.ribbon').boundingBox();
  check('лента 793.5×60', near(rb.width, 793.5, 0.7) && near(rb.height, 60, 0.7), `${rb.width}×${rb.height}`);
  const a11y = await page.evaluate(() => ({
    demoHidden: document.querySelector('#qah-demo-nav').getAttribute('aria-hidden'),
    demoInert: document.querySelector('#qah-demo-nav').inert,
    cmdInert: document.querySelector('.cmd').inert,
    chatInert: document.querySelector('.chat').inert,
    spacesInert: document.querySelector('.spaces').inert,
    stageInert: document.querySelector('.stageview').inert,
    appInert: document.querySelector('.app').inert,
    helpVisible: (() => { const h = document.querySelector('#qah-demo-help'); const cs = getComputedStyle(h); const r = h.getBoundingClientRect(); return cs.display !== 'none' && cs.visibility !== 'hidden' && r.width >= 34 && r.height >= 34; })(),
  }));
  check('скрытые слои инертны и скрыты от чтения', a11y.demoHidden === 'true' && a11y.demoInert && a11y.cmdInert && a11y.chatInert && a11y.spacesInert && a11y.stageInert && !a11y.appInert,
    JSON.stringify(a11y));
  check('кнопка помощи видна', a11y.helpVisible);
  const clock = await page.evaluate(() => {
    const b = document.querySelector('.rb-time [data-clock]').textContent.trim();
    const d = document.querySelector('.rb-time [data-date]').textContent.trim();
    const long = document.querySelector('[data-date-long]').textContent.trim();
    return { b, d, long };
  });
  check('живые часы и дата', /^\d{2}:\d{2}$/.test(clock.b) && clock.d.length > 4 && /[а-яё]/i.test(clock.d) && clock.long.length > 8,
    JSON.stringify(clock));

  // Подсказка появляется с задержкой.
  const before = await page.evaluate(() => getComputedStyle(document.querySelector('.rb-play'), '::before').opacity);
  await page.hover('.rb-play');
  await page.waitForTimeout(160);
  const mid = await page.evaluate(() => getComputedStyle(document.querySelector('.rb-play'), '::before').opacity);
  await page.waitForTimeout(340);
  const after = await page.evaluate(() => getComputedStyle(document.querySelector('.rb-play'), '::before').opacity);
  check('подсказка ленты появляется с задержкой', +before === 0 && +mid < 0.2 && +after > 0.9, `${before} → ${mid} → ${after}`);
  await page.mouse.move(40, 200);
}

/* ── 2. Кнопки ленты ───────────────────────────────────── */
{
  await page.click('.rb-app--notes');
  await settle();
  check('заметки открывают «Потоки» с потоком «Смета 2027»', await state() === 'spaces' && await flow() === 'work');
  await page.click('.rb-launch');
  await settle();
  check('повторный клик по «Пуску» сворачивает «Потоки»', await state() === 'desk');

  await page.click('.rb-app--canvas');
  await settle();
  const label = await page.evaluate(() => document.querySelector('[data-flow-label]').textContent.trim());
  check('холст открывает поток «Тихий шум»', await state() === 'spaces' && await flow() === 'quiet' && label === 'Тихий шум', label);
  await page.keyboard.press('Escape');
  await settle();
  check('Esc возвращает на стол', await state() === 'desk');

  await page.click('.rb-app--console');
  await settle();
  check('консоль открывает командную строку и фокус в поле', await state() === 'cmd' && await focusOn('#qah-cmd-input'),
    await page.evaluate(() => document.activeElement?.id));
  await page.keyboard.press('Escape');
  await settle();
  check('после закрытия фокус вернулся на кнопку консоли', await focusOn('.rb-app--console'));

  await page.click('.rb-app--settings');
  await settle();
  const curtainOx = await page.evaluate(() => getComputedStyle(document.querySelector('.curtain')).getPropertyValue('--curtain-ox').trim());
  check('настройки открывают шторку из своей точки', await state() === 'curtain' && curtainOx !== '' && curtainOx !== '50%', curtainOx);
  await page.keyboard.press('Escape');
  await settle();

  await page.click('.rb-time');
  await settle();
  check('клик по часам открывает шторку', await state() === 'curtain');
  await page.keyboard.press('Escape');
  await settle();

  await page.click('.rb-ai');
  await settle();
  check('искра открывает диалог и фокус в поле', await state() === 'chat' && await focusOn('#qah-chat-input'));
  await page.keyboard.press('Escape');
  await settle();
  check('фокус вернулся на искру', await focusOn('.rb-ai'));

  await page.click('.rb-play');
  await settle();
  check('play открывает сцену и hash #stage', await state() === 'stage' && await page.evaluate(() => location.hash) === '#stage');
  await page.keyboard.press('Escape');
  await settle();
  check('фокус вернулся на play ленты', await focusOn('.rb-play'));
}

/* ── 3. История, стек, фон и жест сцены ────────────────── */
{
  await desk();
  await page.click('.rb-play');
  await settle();
  await page.goBack();
  await page.waitForFunction(() => window.qah.state === 'desk', null, { timeout: 5000 });
  await settle();
  check('кнопка «Назад» браузера возвращает со сцены на стол', await state() === 'desk' && await page.evaluate(() => location.hash) === '#desk');

  await page.click('.rb-play');
  await settle();
  await page.evaluate(() => document.querySelector('.stageview').focus());
  await page.keyboard.press('Control+k');
  await settle();
  check('Ctrl+K из сцены открывает команды поверх неё', await state() === 'cmd' && (await page.evaluate(() => window.qah.ancestors)).includes('stage'),
    JSON.stringify(await page.evaluate(() => window.qah.ancestors)));
  await page.keyboard.press('Escape');
  await settle();
  check('Esc закрывает только верхний слой — сцену', await state() === 'stage');
  await page.keyboard.press('Escape');
  await settle();
  check('второй Esc закрывает сцену', await state() === 'desk');

  await page.click('.rb-play');
  await settle();
  await page.evaluate(() => window.qah.player.setIdleDelay(600000));
  await page.mouse.click(960, 820);
  await settle();
  check('клик по фону сцены сворачивает её', await state() === 'desk');

  await page.click('.rb-play');
  await settle();
  await page.evaluate(() => window.qah.player.setIdleDelay(600000));
  await page.mouse.move(960, 740);
  await page.mouse.down();
  await page.mouse.move(960, 800, { steps: 5 });
  await page.mouse.move(960, 880, { steps: 6 });
  await page.mouse.up();
  await settle();
  check('потянуть сцену вниз больше 90 px — сворачивает', await state() === 'desk');

  await page.click('.rb-play');
  await settle();
  await page.evaluate(() => window.qah.player.setIdleDelay(600000));
  await page.mouse.move(960, 740);
  await page.mouse.down();
  await page.mouse.move(960, 780, { steps: 4 });
  await page.mouse.up();
  await settle();
  check('короткое протягивание не закрывает сцену', await state() === 'stage');
  await page.keyboard.press('Escape');
  await settle();

  const inert = await page.evaluate(() => ({
    cmd: document.querySelector('.cmd').inert, cap: document.querySelector('.cap').inert,
    ribbon: document.querySelector('.ribbon').inert, app: document.querySelector('.app').inert,
  }));
  check('на столе инертны только скрытые слои', inert.cmd && !inert.cap && !inert.ribbon && !inert.app, JSON.stringify(inert));
}

/* ── 4. Панель сценариев ? и F1 ─────────────────────────── */
{
  await desk();
  await page.keyboard.press('?');
  await settle();
  const opened = await page.evaluate(() => ({ open: window.qah.demoOpen, inert: document.querySelector('#qah-demo-nav').inert, hidden: document.querySelector('#qah-demo-nav').getAttribute('aria-hidden') }));
  check('клавиша ? открывает панель сценариев', opened.open && !opened.inert && opened.hidden === 'false');
  await page.keyboard.press('6');
  await settle();
  check('цифра 6 в панели открывает «Потоки»', await state() === 'spaces');
  await page.keyboard.press('Escape');
  await settle();
  check('Esc сначала закрывает панель, оставляя сцену/потоки', await state() === 'spaces' && !(await page.evaluate(() => window.qah.demoOpen)));
  await page.keyboard.press('Escape');
  await settle();
  check('следующий Esc закрывает «Потоки»', await state() === 'desk');
  // Без открытой панели цифры не работают.
  await page.keyboard.press('5');
  await page.waitForTimeout(250);
  check('без панели цифры не переключают сцены', await state() === 'desk');
  await page.keyboard.press('F1');
  await settle();
  check('F1 тоже открывает панель', await page.evaluate(() => window.qah.demoOpen));
  await page.keyboard.press('F1');
  await settle();
}

/* ── 5. Сцена как живой плеер ──────────────────────────── */
{
  await desk();
  await stageOpen();
  const init = await page.evaluate(() => ({
    idx: window.qah.player.index, title: window.qah.player.track.title,
    tracks: window.qah.player.tracks.length,
    count: document.querySelectorAll('.st-track').length,
    cur: document.querySelector('.st-track.is-on')?.dataset.track,
    eq: !!document.querySelector('.st-track.is-on .st-eq'),
    dur: document.querySelector('#qah-progress').max,
    label: document.querySelector('.st-now [data-now-title]')?.textContent,
  }));
  check('в сцене 5 треков, активен «Тёплый шум»', init.tracks === 5 && init.count === 5 && init.idx === 2 && init.title === 'Тёплый шум' && init.cur === '2' && init.eq && +init.dur === 248 && init.label === 'Тёплый шум',
    JSON.stringify(init));

  await page.click('.st-track[data-track="0"]');
  await settle();
  const t0 = await page.evaluate(() => ({
    idx: window.qah.player.index, title: window.qah.player.track.title,
    now: document.querySelector('.st-now [data-now-title]').textContent,
    sub: document.querySelector('.st-now [data-now-sub]').textContent,
    cur: document.querySelector('.st-track.is-on')?.dataset.track,
    max: document.querySelector('#qah-progress').max,
    val: document.querySelector('#qah-progress').value,
    oldDur: document.querySelector('.st-track[data-track="2"] .st-track__dur')?.textContent,
    rb: document.querySelector('[data-rb-title]').textContent,
  }));
  check('выбор трека в очереди меняет сцену и ленту', t0.idx === 0 && t0.title === 'Северный свет' && t0.now === 'Северный свет' && /Мираж/.test(t0.sub) && t0.cur === '0' && +t0.max === 204 && +t0.val <= 2 && t0.oldDur === '4:08' && t0.rb === 'Северный свет',
    JSON.stringify(t0));

  // Пауза, перемотка и громкость с клавиатуры.
  await page.evaluate(() => document.querySelector('.stageview').focus());
  await page.keyboard.press('Space');
  await page.waitForTimeout(120);
  let p = await page.evaluate(() => ({ playing: window.qah.player.playing, pos: window.qah.player.position, paused: document.querySelector('.rb-media').classList.contains('is-paused'), play: document.querySelector('#qah-play').dataset.tip, aria: document.querySelector('#qah-play').getAttribute('aria-label') }));
  check('Space ставит паузу', !p.playing && p.paused && /Воспроизвести/.test(p.play) && p.aria === 'Воспроизвести', JSON.stringify(p));
  const pos0 = p.pos;
  await page.keyboard.press('ArrowRight');
  await page.waitForTimeout(120);
  p = await page.evaluate(() => ({ pos: window.qah.player.position, el: document.querySelector('[data-elapsed]').textContent }));
  const fmt = sec => `${Math.floor(sec / 60)}:${String(sec % 60).padStart(2, '0')}`;
  check('стрелка вправо перематывает на +5 с', p.pos === Math.min(204, pos0 + 5) && p.el === fmt(Math.min(204, pos0 + 5)), JSON.stringify({ pos0, ...p }));
  await page.keyboard.press('ArrowLeft');
  await page.waitForTimeout(120);
  const posBack = await page.evaluate(() => window.qah.player.position);
  check('стрелка влево перематывает на −5 с', posBack === Math.max(0, pos0), `${pos0} → ${posBack}`);
  const v0 = await page.evaluate(() => window.qah.player.volume);
  await page.keyboard.press('ArrowUp');
  await page.waitForTimeout(120);
  const v1 = await page.evaluate(() => window.qah.player.volume);
  await page.keyboard.press('ArrowDown');
  await page.waitForTimeout(120);
  const v2 = await page.evaluate(() => window.qah.player.volume);
  check('стрелки вверх/вниз меняют громкость', v1 === Math.min(100, v0 + 5) && v2 === v0, `${v0} → ${v1} → ${v2}`);
  await page.keyboard.press('m');
  await page.waitForTimeout(120);
  const muted1 = await page.evaluate(() => ({ m: window.qah.player.muted, cls: document.querySelector('#qah-mute').classList.contains('is-muted'), vol: document.querySelector('#qah-volume').value }));
  check('M выключает звук и обнуляет ползунок', muted1.m && muted1.cls && muted1.vol === '0', JSON.stringify(muted1));
  await page.click('#qah-mute');
  await page.waitForTimeout(120);
  const muted2 = await page.evaluate(() => ({ m: window.qah.player.muted, vol: document.querySelector('#qah-volume').value }));
  check('кнопка динамика включает звук обратно', !muted2.m && +muted2.vol === v2, JSON.stringify(muted2));

  // Ползунок перемотки и громкости.
  await page.evaluate(() => {
    const pr = document.querySelector('#qah-progress');
    pr.value = '100';
    pr.dispatchEvent(new Event('input', { bubbles: true }));
  });
  await page.waitForTimeout(120);
  const seek = await page.evaluate(() => ({
    pos: window.qah.player.position, el: document.querySelector('[data-elapsed]').textContent,
    sub: document.querySelector('[data-rb-sub]').textContent,
    fill: document.querySelector('#qah-progress').style.getPropertyValue('--p'),
  }));
  check('ползунок перемотки меняет время и подпись ленты', seek.pos === 100 && seek.el === '1:40' && /1:40/.test(seek.sub) && seek.fill.includes('%'), JSON.stringify(seek));
  await page.evaluate(() => {
    const v = document.querySelector('#qah-volume');
    v.value = '40';
    v.dispatchEvent(new Event('input', { bubbles: true }));
  });
  await page.waitForTimeout(120);
  const vol = await page.evaluate(() => ({ v: window.qah.player.volume, fill: document.querySelector('#qah-volume').style.getPropertyValue('--p') }));
  check('ползунок громкости работает', vol.v === 40 && vol.fill.includes('40'), JSON.stringify(vol));

  // Кнопки next/prev и play.
  await page.click('[data-player="next"]');
  await page.waitForTimeout(150);
  const nextT = await page.evaluate(() => ({ idx: window.qah.player.index, title: window.qah.player.track.title, now: document.querySelector('.st-tp__title, [data-tp-title]')?.textContent, pos: window.qah.player.position }));
  check('кнопка «следующий» включает трек 02', nextT.idx === 1 && nextT.title === 'Стеклянный дождь' && nextT.pos <= 1 && /Стеклянный/.test(nextT.now || ''), JSON.stringify(nextT));
  await page.click('[data-player="prev"]');
  await page.waitForTimeout(150);
  check('кнопка «предыдущий» возвращает на трек 01', await page.evaluate(() => window.qah.player.index) === 0);
  await page.click('#qah-play');
  await page.waitForTimeout(150);
  const resumed = await page.evaluate(() => ({ playing: window.qah.player.playing, paused: document.querySelector('.rb-media').classList.contains('is-paused') }));
  check('кнопка play в капсуле возобновляет воспроизведение', resumed.playing && !resumed.paused, JSON.stringify(resumed));

  // Очередь: скрыть/показать.
  await page.click('#qah-queue-toggle');
  await page.waitForTimeout(150);
  let q = await page.evaluate(() => ({ hidden: document.querySelector('.stageview').classList.contains('is-queue-hidden'), pressed: document.querySelector('#qah-queue-toggle').getAttribute('aria-pressed') }));
  check('кнопка очереди скрывает список', q.hidden && q.pressed === 'true', JSON.stringify(q));
  await page.evaluate(() => document.querySelector('.stageview').focus());
  await page.keyboard.press('q');
  await page.waitForTimeout(150);
  q = await page.evaluate(() => ({ hidden: document.querySelector('.stageview').classList.contains('is-queue-hidden'), pressed: document.querySelector('#qah-queue-toggle').getAttribute('aria-pressed') }));
  check('Q возвращает очередь', !q.hidden && q.pressed === 'false', JSON.stringify(q));

  // Автопереход в конце трека.
  await page.evaluate(() => { window.qah.player.setTrack(0, { autoplay: true }); window.qah.player.seek(203); });
  await page.waitForFunction(() => window.qah.player.index === 1, null, { timeout: 4500 });
  check('в конце трека включается следующий', await page.evaluate(() => window.qah.player.index) === 1);

  // Бездействие и пробуждение мышью (ускоренный таймер).
  await page.evaluate(() => window.qah.player.setIdleDelay(220));
  await page.waitForFunction(() => document.querySelector('.stageview').classList.contains('is-idle'), null, { timeout: 2500 });
  const idleOn = await page.evaluate(() => document.querySelector('.stageview').classList.contains('is-idle'));
  await page.mouse.move(520, 430);
  await page.waitForTimeout(120);
  const idleOff = await page.evaluate(() => !document.querySelector('.stageview').classList.contains('is-idle'));
  check('сцена сама приглушается и просыпается от мыши', idleOn && idleOff);
  await page.evaluate(() => document.querySelector('.stageview').classList.add('is-idle'));
  await page.waitForTimeout(420);
  const idleOpacity = await page.evaluate(() => ({
    tp: +getComputedStyle(document.querySelector('.st-transport')).opacity,
    top: +getComputedStyle(document.querySelector('.st-top')).opacity,
  }));
  await page.evaluate(() => document.querySelector('.stageview').classList.remove('is-idle'));
  await page.waitForTimeout(420);
  const awakeOpacity = await page.evaluate(() => +getComputedStyle(document.querySelector('.st-transport')).opacity);
  check('у бездействующих элементов сцены приглушены кнопки', idleOpacity.tp < 0.4 && idleOpacity.top < 0.4 && awakeOpacity === 1,
    JSON.stringify({ idleOpacity, awakeOpacity }));
  await page.evaluate(() => window.qah.player.setIdleDelay(600000));

  // Выход сохраняет трек в ленте.
  const beforeExit = await page.evaluate(() => ({ idx: window.qah.player.index, title: window.qah.player.track.title, artist: window.qah.player.track.artist, pos: window.qah.player.position, playing: window.qah.player.playing }));
  await page.keyboard.press('Escape');
  await settle();
  const rbAfter = await page.evaluate(() => ({
    title: document.querySelector('[data-rb-title]').textContent,
    sub: document.querySelector('[data-rb-sub]').textContent,
    paused: document.querySelector('.rb-media').classList.contains('is-paused'),
  }));
  check('после выхода лента показывает тот же трек и время', await state() === 'desk' && rbAfter.title === beforeExit.title && rbAfter.sub.startsWith(beforeExit.artist) && rbAfter.sub.includes(':') && rbAfter.paused === !beforeExit.playing,
    JSON.stringify({ beforeExit, rbAfter }));
  await page.click('.rb-play');
  await settle();
  await page.evaluate(() => window.qah.player.setIdleDelay(600000));
  const reopened = await page.evaluate(() => ({ idx: window.qah.player.index, pos: window.qah.player.position }));
  check('при возврате в сцену трек и позиция сохранены', reopened.idx === beforeExit.idx && reopened.pos >= beforeExit.pos, JSON.stringify({ beforeExit, reopened }));
  await page.keyboard.press('Escape');
  await settle();
}

/* ── 6. Командная строка ───────────────────────────────── */
{
  await desk();
  await page.keyboard.press('Control+k');
  await settle();
  const c0 = await page.evaluate(() => ({
    state: window.qah.state, active: document.activeElement?.id,
    value: document.querySelector('#qah-cmd-input').value,
    sel: [document.querySelector('#qah-cmd-input').selectionStart, document.querySelector('#qah-cmd-input').selectionEnd],
    rows: document.querySelectorAll('.cmd-row').length,
    groups: [...document.querySelectorAll('.cmd__label')].map(n => n.textContent),
    status: document.querySelector('#qah-cmd-status').textContent,
    prev: document.querySelector('#qah-cmd-meta-title').textContent,
    origin: getComputedStyle(document.querySelector('.cmd')).getPropertyValue('--cmd-ox').trim(),
  }));
  check('Ctrl+K открывает живую командную строку', c0.state === 'cmd' && c0.active === 'qah-cmd-input' && c0.value === 'смета' && c0.sel[0] === 0 && c0.sel[1] === 5 && c0.origin === '50%',
    JSON.stringify(c0));
  check('запрос «смета»: 5 строк и три группы', c0.rows === 5 && c0.groups.includes('Лучшее') && c0.groups.includes('Действия') && c0.groups.includes('Приложение') && c0.status === 'Найдено: 5',
    JSON.stringify({ rows: c0.rows, groups: c0.groups, status: c0.status }));
  await page.keyboard.press('ArrowDown');
  await page.waitForTimeout(100);
  const c1 = await page.evaluate(() => ({
    sel: document.querySelector('.cmd-row.is-sel b')?.textContent,
    prev: document.querySelector('#qah-cmd-meta-title').textContent,
    active: document.querySelector('#qah-cmd-input').getAttribute('aria-activedescendant'),
  }));
  check('стрелка вниз двигает выбор и предпросмотр', c1.sel === 'Открыть в Числах' && c1.prev === 'Открыть в Числах' && c1.active === 'qah-cmd-opt-1', JSON.stringify(c1));
  await page.keyboard.press('ArrowUp');
  await page.waitForTimeout(100);

  await page.fill('#qah-cmd-input', '');
  await page.waitForTimeout(100);
  const cEmpty = await page.evaluate(() => ({ rows: document.querySelectorAll('.cmd-row').length, status: document.querySelector('#qah-cmd-status').textContent }));
  check('пустой запрос показывает подборку из 6 команд', cEmpty.rows === 6 && /Индекс готов/.test(cEmpty.status), JSON.stringify(cEmpty));

  await page.fill('#qah-cmd-input', 'сцена');
  await page.waitForTimeout(100);
  const cScene = await page.evaluate(() => ({ rows: document.querySelectorAll('.cmd-row').length, title: document.querySelector('.cmd-row b')?.textContent, status: document.querySelector('#qah-cmd-status').textContent }));
  check('запрос «сцена» находит сцену и сценарии, первым — открыть сцену', cScene.rows === 2 && /сцену/.test(cScene.title) && cScene.status === 'Найдено: 2', JSON.stringify(cScene));
  await page.keyboard.press('Enter');
  await settle();
  check('Enter по «Открыть сцену» открывает сцену', await state() === 'stage');
  await page.keyboard.press('Escape');
  await settle();

  await page.keyboard.press('Control+k');
  await settle();
  await page.fill('#qah-cmd-input', 'потоки');
  await page.waitForTimeout(100);
  await page.keyboard.press('Enter');
  await settle();
  check('Enter по «Открыть Потоки» открывает потоки', await state() === 'spaces');
  await page.keyboard.press('Escape');
  await settle();

  await page.keyboard.press('Control+k');
  await settle();
  await page.fill('#qah-cmd-input', 'абракадабра');
  await page.waitForTimeout(100);
  const cNone = await page.evaluate(() => ({ rows: document.querySelectorAll('.cmd-row').length, empty: !!document.querySelector('.cmd__empty'), title: document.querySelector('#qah-cmd-meta-title').textContent }));
  check('неизвестный запрос показывает пустое состояние', cNone.rows === 0 && cNone.empty && cNone.title === 'Ничего не найдено', JSON.stringify(cNone));

  await page.fill('#qah-cmd-input', 'смета');
  await page.waitForTimeout(100);
  const shareBtn = page.locator('.cmd-row', { hasText: 'Поделиться с командой' });
  await shareBtn.click();
  await page.waitForTimeout(150);
  const cShare = await page.evaluate(() => ({ state: window.qah.state, toast: document.querySelector('#qah-toast').textContent, on: document.querySelector('#qah-toast').classList.contains('is-on') }));
  check('действие «Поделиться» остаётся в строке и показывает уведомление', cShare.state === 'cmd' && cShare.on && /скопирована/.test(cShare.toast), JSON.stringify(cShare));
  await page.fill('#qah-cmd-input', 'смета');
  await page.waitForTimeout(100);
  await page.keyboard.press('Enter');
  await settle();
  const cFile = await page.evaluate(() => ({ state: window.qah.state, toast: document.querySelector('#qah-toast').textContent }));
  check('Enter по файлу открывает стол с уведомлением', cFile.state === 'desk' && /Открыто/.test(cFile.toast), JSON.stringify(cFile));
}

/* ── 7. «Потоки» по задачам и жесты ────────────────────── */
{
  await desk();
  await page.click('.rb-launch');
  await settle();
  const s0 = await page.evaluate(() => ({
    spaces: document.querySelectorAll('.space').length,
    cards: [...document.querySelectorAll('.space')].map(s => s.querySelectorAll('.wincard').length),
    cur: document.querySelector('.space.is-current')?.dataset.flow,
    label: document.querySelector('[data-flow-label]').textContent.trim(),
    titles: [...document.querySelectorAll('.space__name')].map(n => n.textContent.trim()),
  }));
  check('в «Потоках» три потока по три окна', s0.spaces === 3 && s0.cards.every(n => n === 3) && s0.cur === 'work' && s0.label === 'Смета 2027' && s0.titles.length === 3,
    JSON.stringify({ spaces: s0.spaces, cards: s0.cards, cur: s0.cur, label: s0.label, titles: s0.titles }));

  await page.keyboard.press(']');
  await page.waitForTimeout(150);
  let f = await flow();
  const labelQ = await page.evaluate(() => document.querySelector('[data-flow-label]').textContent.trim());
  check('клавиша ] переключает поток на «Тихий шум»', f === 'quiet' && labelQ === 'Тихий шум', `${f}, ${labelQ}`);
  await page.keyboard.press('[');
  await page.waitForTimeout(120);
  check('клавиша [ возвращает поток', await flow() === 'work');
  await page.keyboard.press('Alt+ArrowRight');
  await page.waitForTimeout(120);
  check('Alt+→ переключает поток', await flow() === 'quiet');
  await page.keyboard.press('Alt+ArrowLeft');
  await page.waitForTimeout(120);
  check('Alt+← возвращает поток', await flow() === 'work');

  await page.mouse.move(960, 560);
  await page.mouse.wheel(42, 0);
  await page.waitForTimeout(180);
  check('горизонтальное колесо переключает поток', await flow() === 'quiet');
  await page.waitForTimeout(520);
  await page.mouse.wheel(-42, 0);
  await page.waitForTimeout(180);
  check('колесо влево возвращает поток', await flow() === 'work');

  await page.waitForTimeout(520);
  await page.mouse.move(1500, 945);
  await page.mouse.down();
  await page.mouse.move(1380, 945, { steps: 6 });
  await page.mouse.move(1250, 945, { steps: 6 });
  await page.mouse.up();
  await page.waitForTimeout(180);
  check('горизонтальный свайп переключает поток', await flow() === 'quiet', await flow());

  // Клик по фону карточки выбирает поток.
  await page.click('.space[data-flow="night"] .space__name');
  await page.waitForTimeout(150);
  check('клик по карточке делает поток активным', await flow() === 'night' && await state() === 'spaces', `${await flow()} / ${await state()}`);
  await page.click('.space[data-flow="night"] .space__new');
  await page.waitForTimeout(120);
  const toastNew = await page.evaluate(() => document.querySelector('#qah-toast').textContent);
  check('«Новое окно» показывает уведомление, оставаясь в потоках', await state() === 'spaces' && /Новое окно/.test(toastNew), toastNew);

  await page.click('.space[data-flow="quiet"] .space__open');
  await settle();
  const openQ = await page.evaluate(() => ({ flow: window.qah.flow, label: document.querySelector('[data-flow-label]').textContent.trim(), toast: document.querySelector('#qah-toast').textContent, appFocus: document.activeElement === document.querySelector('.app') }));
  check('«Открыть» в потоке ведёт на стол с выбранным потоком', await state() === 'desk' && openQ.flow === 'quiet' && openQ.label === 'Тихий шум' && /открыт/.test(openQ.toast), JSON.stringify(openQ));

  await page.click('.rb-launch');
  await settle();
  await page.click('.space[data-flow="night"] .wincard--lg');
  await settle();
  const card = await page.evaluate(() => ({ state: window.qah.state, flow: window.qah.flow, label: document.querySelector('[data-flow-label]').textContent.trim() }));
  check('клик по окну в карточке открывает его поток на столе', card.state === 'desk' && card.flow === 'night' && card.label === 'Ночь', JSON.stringify(card));

  await page.click('.rb-app--notes');
  await settle();
  check('кнопка заметок снова выбирает рабочий поток', await state() === 'spaces' && await flow() === 'work');
  await page.keyboard.press('Escape');
  await settle();
}

/* ── 8. Диалог QAH ─────────────────────────────────────── */
{
  await desk();
  await page.click('.rb-ai');
  await settle();
  const before = await page.locator('#qah-chat-msgs > div').count();
  await page.fill('#qah-chat-input', 'Сколько строк в смете?');
  await page.keyboard.press('Enter');
  await page.waitForTimeout(180);
  const after = await page.evaluate(() => {
    const nodes = [...document.querySelectorAll('#qah-chat-msgs > div')];
    const user = nodes.filter(n => n.classList.contains('msg-user')).pop();
    const ai = nodes.filter(n => n.classList.contains('msg-ai')).pop();
    return {
      count: nodes.length,
      user: user?.textContent,
      meta: user?.querySelector('.msg-meta')?.textContent,
      ai: ai?.querySelector('.msg-ai__bubble')?.textContent,
      input: document.querySelector('#qah-chat-input').value,
      focus: document.activeElement === document.querySelector('#qah-chat-input'),
    };
  });
  check('Enter отправляет сообщение и получает ответ про смету', after.count === before + 2 && /Сколько строк/.test(after.user) && /^\d{2}:\d{2}$/.test(after.meta) && /12 строк/.test(after.ai) && after.input === '' && after.focus,
    JSON.stringify({ before, ...after }));

  const chips = page.locator('#qah-chat-msgs .qchip[data-prompt]');
  const chipCount = await chips.count();
  await chips.first().click();
  await page.waitForTimeout(180);
  const chipRes = await page.evaluate(() => {
    const nodes = [...document.querySelectorAll('#qah-chat-msgs > div')];
    return { count: nodes.length, ai: nodes.filter(n => n.classList.contains('msg-ai')).pop()?.querySelector('.msg-ai__bubble')?.textContent };
  });
  check('подсказка-чип отправляет готовый вопрос', chipCount > 0 && chipRes.count === before + 4 && chipRes.ai.length > 10, JSON.stringify(chipRes));

  // Безопасный вывод текста пользователя.
  await page.fill('#qah-chat-input', '<b>жирный?</b>');
  await page.keyboard.press('Enter');
  await page.waitForTimeout(160);
  const safe = await page.evaluate(() => ({
    bold: [...document.querySelectorAll('#qah-chat-msgs .msg-user b')].length,
    txt: [...document.querySelectorAll('#qah-chat-msgs .msg-user')].pop()?.textContent,
  }));
  check('пользовательский текст выводится как текст, а не HTML', safe.bold === 0 && safe.txt.includes('<b>жирный?</b>'), JSON.stringify(safe));

  await page.click('.chat__win button[data-tip="Свернуть"]');
  await settle();
  check('кнопка сворачивания диалога возвращает на стол', await state() === 'desk' && await focusOn('.rb-ai'));
}

/* ── 9. Доступность, контраст, размытие, reduced motion ── */
{
  await desk();
  const css = await page.evaluate(() => {
    const lum = c => {
      const [r, g, b] = c.match(/\d+(\.\d+)?/g).slice(0, 3).map(Number).map(v => { v /= 255; return v <= 0.03928 ? v / 12.92 : ((v + 0.055) / 1.055) ** 2.4; });
      return 0.2126 * r + 0.7152 * g + 0.0722 * b;
    };
    const ratio = (a, b) => { const l1 = lum(a), l2 = lum(b); return (Math.max(l1, l2) + 0.05) / (Math.min(l1, l2) + 0.05); };
    const paper = 'rgb(244, 241, 234)';
    const sub = getComputedStyle(document.querySelector('.head-title span')).color;
    const rbSub = getComputedStyle(document.querySelector('.rb-time span')).color;
    const hidden = {
      cmd: getComputedStyle(document.querySelector('.cmd')).backdropFilter,
      curtain: getComputedStyle(document.querySelector('.curtain')).backdropFilter,
      chat: getComputedStyle(document.querySelector('.chat')).backdropFilter,
      spaces: getComputedStyle(document.querySelector('.spaces')).backdropFilter,
    };
    return {
      sub, ratioSub: ratio(sub, paper), rbSub, ratioRb: ratio(rbSub, paper),
      hidden,
      reduced: matchMedia('(prefers-reduced-motion: reduce)').matches,
    };
  });
  check('вторичный текст на светлом стекле ≥ 4.5:1', css.ratioSub >= 4.5 && css.ratioRb >= 4.5, `${css.sub} ${css.ratioSub.toFixed(2)}; ${css.rbSub} ${css.ratioRb.toFixed(2)}`);
  check('у скрытых слоёв отключено размытие', Object.values(css.hidden).every(v => v === 'none'), JSON.stringify(css.hidden));

  await page.keyboard.press('Control+k');
  await settle();
  const shownBlur = await page.evaluate(() => getComputedStyle(document.querySelector('.cmd')).backdropFilter);
  check('у активного слоя размытие включается', /blur\(/.test(shownBlur), shownBlur);
  // Размеры целей нажатия.
  await page.keyboard.press('Escape');
  await settle();
  await page.click('.rb-play');
  await settle();
  await page.evaluate(() => window.qah.player.setIdleDelay(600000));
  const hit = await page.evaluate(() => {
    const r = s => { const e = document.querySelector(s); const b = e.getBoundingClientRect(); return [Math.round(b.width), Math.round(b.height)]; };
    return { tpBtn: r('.st-tp__btn'), tpIcon: r('.st-tp__iconbtn'), tpPlay: r('.st-tp__play'), queue: r('#qah-queue-toggle') };
  });
  check('крупные цели нажатия в сцене', hit.tpBtn[0] >= 35 && hit.tpBtn[1] >= 35 && hit.tpIcon[0] >= 35 && hit.tpIcon[1] >= 35 && hit.tpPlay[0] >= 36 && hit.tpPlay[1] >= 36 && hit.queue[0] >= 35,
    JSON.stringify(hit));
  await page.keyboard.press('Escape');
  await settle();
  const helpHit = await page.locator('#qah-demo-help').boundingBox();
  check('кнопка помощи — цель не меньше 34 px', helpHit.width >= 34 && helpHit.height >= 34, `${helpHit.width}×${helpHit.height}`);

  await page.emulateMedia({ reducedMotion: 'reduce' });
  const reduced = await page.evaluate(() => {
    const d = s => parseFloat(getComputedStyle(document.querySelector(s)).transitionDuration) || 0;
    return { ribbon: d('.ribbon'), stage: d('.stageview'), app: d('.app'), mq: matchMedia('(prefers-reduced-motion: reduce)').matches };
  });
  check('prefers-reduced-motion отключает переходы', reduced.mq && reduced.ribbon <= 0.001 && reduced.stage <= 0.001 && reduced.app <= 0.001, JSON.stringify(reduced));
  await page.emulateMedia({ reducedMotion: 'no-preference' });
  await page.waitForTimeout(120);
}

/* ── 10. Режим съёмки: фиксированные часы и скрытая панель ─ */
{
  const p2 = await browser.newPage({ viewport: { width: 1920, height: 1080 }, deviceScaleFactor: 1 });
  await p2.goto(url + '?capture=1');
  await p2.evaluate(() => document.fonts.ready);
  await p2.waitForTimeout(200);
  const cap = await p2.evaluate(() => ({
    clock: document.querySelector('.rb-time [data-clock]').textContent.trim(),
    date: document.querySelector('.rb-time [data-date]').textContent.trim(),
    help: getComputedStyle(document.querySelector('#qah-demo-help')).display,
    demo: getComputedStyle(document.querySelector('#qah-demo-nav')).display,
    body: document.body.className,
  }));
  check('режим съёмки: часы 18:44 и панель скрыта', cap.clock === '18:44' && cap.date === 'сб, 2 янв.' && cap.help === 'none' && cap.demo === 'none' && /capture/.test(cap.body), JSON.stringify(cap));
  await p2.close();
}

check('ошибок в консоли нет', errors.length === 0, errors.join('; '));
await browser.close();

const failed = checks.filter(c => !c.ok);
if (failed.length) {
  console.error(`\nПровалено проверок: ${failed.length} из ${checks.length}`);
  failed.forEach(f => console.error('  FAIL ' + f.name + (f.detail ? ' — ' + f.detail : '')));
  process.exit(1);
}
console.log(`\nВсе проверки пройдены: ${checks.length}`);
