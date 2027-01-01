// Скриншоты страницы «macOS × QAH»: каждый .screen — ровно 1920×1080, плюс вся страница.
// node tools/shot-macos.mjs
import { chromium } from 'playwright';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const out = path.join(root, 'shots');
const browser = await chromium.launch({ args: ['--force-device-scale-factor=1', '--font-render-hinting=none'] });
const page = await browser.newPage({ viewport: { width: 1920, height: 1080 }, deviceScaleFactor: 1 });
const errors = [];
page.on('console', (m) => { if (m.type() === 'error') errors.push(m.text()); });
page.on('pageerror', (e) => errors.push(String(e)));
await page.goto('file://' + path.join(root, 'macos.html'));
await page.waitForTimeout(800);
await page.evaluate(() => document.fonts.ready);
await page.waitForTimeout(500);

await page.evaluate(() => document.body.classList.add('capture'));
const shots = await page.$$('figure.shot');
for (let i = 0; i < shots.length; i++) {
  const name = `macos-${String(i + 1).padStart(2, '0')}.png`;
  await page.evaluate((idx) => {
    document.querySelectorAll('figure.shot').forEach((f, n) => f.classList.toggle('active', n === idx));
  }, i);
  await page.waitForTimeout(320);
  const screen = await page.$('figure.shot.active .screen');
  const box = await screen.boundingBox();
  await page.screenshot({ path: path.join(out, name), clip: { x: box.x, y: box.y, width: box.width, height: box.height } });
  console.log(name, Math.round(box.width), 'x', Math.round(box.height));
}
await page.evaluate(() => document.body.classList.remove('capture'));
await page.setViewportSize({ width: 1280, height: 1000 });
await page.waitForTimeout(400);
await page.screenshot({ path: path.join(out, 'macos-full.png'), fullPage: true });
console.log('console errors:', errors.length);
for (const e of errors.slice(0, 8)) console.log('  !', e);
await browser.close();
