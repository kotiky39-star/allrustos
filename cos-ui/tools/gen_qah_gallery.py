# Генератор галереи концепции «Поток» (QAH Flow).
# Собирает qah-gallery.html из иконок, описаний сцен и screenshots.
import os

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ICONS = open(os.path.join(ROOT, 'qah-assets', 'icons.svg'), encoding='utf-8').read()

CSS = r"""
@font-face {
  font-family: 'Inter';
  src: url('qah-assets/InterVariable.woff2') format('woff2');
  font-weight: 100 900;
  font-style: normal;
  font-display: swap;
}
* { box-sizing: border-box; }
html { scroll-behavior: smooth; }
body {
  margin: 0; background: #f2efe8; color: #15221f;
  font-family: 'Inter', system-ui, sans-serif;
  font-optical-sizing: auto; font-feature-settings: "cv05", "ss01";
  -webkit-font-smoothing: antialiased; overflow-x: hidden;
}
body::before {
  content: ""; position: fixed; inset: 0; z-index: -1; pointer-events: none;
  background:
    radial-gradient(1100px 700px at 82% -6%, rgba(42, 199, 179, .20), transparent 62%),
    radial-gradient(900px 620px at 2% 22%, rgba(224, 122, 85, .15), transparent 65%),
    radial-gradient(900px 700px at 88% 74%, rgba(12, 133, 120, .12), transparent 64%),
    linear-gradient(180deg, #f6f3ec 0%, #f0ede5 46%, #eef2ec 100%);
}
.px { width: 24px; height: 24px; fill: currentColor; flex: none; shape-rendering: crispEdges; }
.ui { width: 18px; height: 18px; fill: none; stroke: currentColor; flex: none; }
a { color: inherit; text-decoration: none; }
.wrap { width: min(1180px, calc(100% - 48px)); margin: 0 auto; }

.top {
  position: sticky; top: 18px; z-index: 40;
  width: min(1180px, calc(100% - 48px)); margin: 18px auto 0;
  display: flex; align-items: center; gap: 16px;
  padding: 7px 8px 7px 10px; border-radius: 999px;
  background: rgba(250, 251, 247, .76);
  -webkit-backdrop-filter: blur(28px) saturate(1.5); backdrop-filter: blur(28px) saturate(1.5);
  border: 1px solid rgba(255, 255, 255, .86);
  box-shadow: 0 18px 48px rgba(11, 48, 42, .13), inset 0 1px 0 rgba(255, 255, 255, .95);
}
.brand { display: flex; align-items: center; gap: 10px; font-size: 13px; font-weight: 690; letter-spacing: -.01em; white-space: nowrap; }
.brand__mark {
  width: 32px; height: 32px; border-radius: 11px; display: grid; place-items: center;
  background: linear-gradient(155deg, #16443f, #0b2825); color: #7deddd;
  box-shadow: 0 5px 12px rgba(8, 40, 35, .24), inset 0 1px 0 rgba(255, 255, 255, .16);
}
.brand__mark .px { width: 17px; height: 17px; }
.brand small { font-weight: 530; color: #7e8f8a; margin-left: 2px; }
.top__links { display: flex; align-items: center; gap: 2px; margin-left: auto; }
.top__links a { padding: 8px 13px; border-radius: 999px; font-size: 12px; font-weight: 560; color: #4c605b; transition: background .2s, color .2s; }
.top__links a:hover { background: rgba(12, 133, 120, .09); color: #0a766b; }
.top__cta {
  height: 36px; padding: 0 15px 0 17px; border-radius: 999px;
  display: inline-flex; align-items: center; gap: 7px; flex: none;
  background: linear-gradient(180deg, #109285, #0a756a); color: #fff;
  font-size: 12px; font-weight: 640;
  box-shadow: 0 6px 16px rgba(10, 117, 106, .28), inset 0 1px 0 rgba(255, 255, 255, .24);
  transition: transform .2s, box-shadow .2s;
}
.top__cta:hover { transform: translateY(-1px); box-shadow: 0 9px 20px rgba(10, 117, 106, .34), inset 0 1px 0 rgba(255, 255, 255, .26); }
.top__cta .ui { width: 13px; height: 13px; stroke-width: 2.1; }

.hero { padding: 78px 0 44px; display: grid; grid-template-columns: minmax(0, 1.2fr) minmax(300px, .8fr); align-items: end; gap: 48px; }
.kicker {
  display: inline-flex; align-items: center; gap: 8px;
  font-size: 10.5px; font-weight: 680; letter-spacing: .14em; text-transform: uppercase;
  color: #0a786d; background: rgba(12, 133, 120, .09);
  border: 1px solid rgba(12, 133, 120, .15);
  padding: 7px 12px; border-radius: 999px;
}
.kicker i { width: 5px; height: 5px; border-radius: 50%; background: #2ac7b3; box-shadow: 0 0 8px rgba(42, 199, 179, .7); }
h1 {
  margin: 22px 0 0; font-size: clamp(78px, 10.8vw, 142px); line-height: .86;
  font-weight: 730; letter-spacing: -.065em; color: #102a26;
}
h1 span { color: #0c8578; }
.hero__lead { margin: 26px 0 0; font-size: 19px; line-height: 1.5; font-weight: 450; letter-spacing: -.014em; color: #40544f; max-width: 660px; }
.hero__lead b { font-weight: 640; color: #1b312d; }
.hero__actions { display: flex; flex-wrap: wrap; gap: 9px; margin-top: 28px; }
.btn {
  height: 46px; padding: 0 19px; border-radius: 15px;
  display: inline-flex; align-items: center; gap: 8px;
  font-size: 13px; font-weight: 640; letter-spacing: -.005em;
  transition: transform .2s, box-shadow .2s, background .2s;
}
.btn:hover { transform: translateY(-1px); }
.btn--primary {
  background: linear-gradient(180deg, #109285, #0a756a); color: #fff;
  box-shadow: 0 10px 24px rgba(10, 117, 106, .30), inset 0 1px 0 rgba(255, 255, 255, .24);
}
.btn--ghost {
  background: rgba(255, 255, 255, .55); color: #314843;
  border: 1px solid rgba(255, 255, 255, .86);
  box-shadow: 0 8px 22px rgba(12, 46, 40, .07), inset 0 1px 0 rgba(255, 255, 255, .85);
}
.btn .ui { width: 15px; height: 15px; stroke-width: 2; }

.pass {
  padding: 20px 20px 18px; border-radius: 28px;
  background: rgba(250, 251, 247, .60);
  -webkit-backdrop-filter: blur(30px) saturate(1.5); backdrop-filter: blur(30px) saturate(1.5);
  border: 1px solid rgba(255, 255, 255, .84);
  box-shadow: 0 28px 70px rgba(10, 44, 38, .13), inset 0 1px 0 rgba(255, 255, 255, .92);
}
.pass__cap { display: flex; align-items: center; justify-content: space-between; padding: 0 3px 13px; border-bottom: 1px solid rgba(20, 52, 47, .08); font-size: 10px; font-weight: 680; letter-spacing: .12em; text-transform: uppercase; color: #82928e; }
.pass__cap b { color: #0a786d; letter-spacing: .08em; }
.pass__grid { display: grid; grid-template-columns: 1fr 1fr; gap: 1px; margin-top: 12px; background: rgba(20, 52, 47, .07); border-radius: 16px; overflow: hidden; }
.pass__cell { background: rgba(250, 251, 247, .74); padding: 13px 13px 12px; }
.pass__cell b { display: block; font-size: 24px; font-weight: 700; letter-spacing: -.04em; color: #16302b; line-height: 1; font-variant-numeric: tabular-nums; }
.pass__cell span { display: block; font-size: 10.5px; font-weight: 520; color: #788985; margin-top: 5px; }
.pass__flow { margin-top: 12px; display: flex; flex-direction: column; gap: 6px; }
.pass__flow div { display: flex; align-items: center; gap: 8px; padding: 8px 10px; border-radius: 12px; background: rgba(255, 255, 255, .46); border: 1px solid rgba(255, 255, 255, .7); font-size: 11px; font-weight: 560; color: #40554f; }
.pass__flow i { font-style: normal; color: #0a8a7d; font-weight: 680; }
.pass__flow em { margin-left: auto; font-style: normal; color: #94a29e; font-variant-numeric: tabular-nums; }

.hero-shot { margin: 6px 0 0; }
.frame {
  margin: 0;
  border-radius: 24px; overflow: hidden; position: relative;
  background: #0c2a26;
  border: 1px solid rgba(255, 255, 255, .62);
  box-shadow: 0 42px 110px rgba(8, 42, 36, .26), 0 10px 28px rgba(8, 42, 36, .12), inset 0 1px 0 rgba(255, 255, 255, .5);
}
.frame img { display: block; width: 100%; height: auto; }
.shot-cap { display: flex; align-items: center; justify-content: space-between; gap: 18px; padding: 14px 6px 0; font-size: 11.5px; font-weight: 530; color: #697b76; }
.shot-cap b { font-weight: 650; color: #263b36; }

.sec { padding-top: 96px; scroll-margin-top: 92px; }
.scene { scroll-margin-top: 96px; }
.sec-head { display: flex; align-items: flex-end; justify-content: space-between; gap: 28px; margin-bottom: 28px; }
.sec-head__l { max-width: 760px; }
.sec-num { display: inline-flex; align-items: center; gap: 8px; font-size: 10.5px; font-weight: 690; letter-spacing: .14em; text-transform: uppercase; color: #0a7c70; }
.sec-num::before { content: ""; width: 22px; height: 1px; background: rgba(10, 124, 112, .5); }
.sec-head h2 { margin: 12px 0 0; font-size: clamp(34px, 4.4vw, 52px); line-height: 1.02; font-weight: 700; letter-spacing: -.045em; color: #112b27; }
.sec-lead { margin: 14px 0 0; font-size: 15.5px; line-height: 1.55; font-weight: 450; color: #566b65; max-width: 640px; }
.sec-head__aside { font-size: 11.5px; line-height: 1.5; color: #7c8d88; text-align: right; max-width: 250px; padding-bottom: 5px; }

.thesis { display: grid; grid-template-columns: repeat(3, 1fr); gap: 14px; }
.card {
  padding: 24px 22px 22px; border-radius: 26px; min-height: 302px;
  background: rgba(250, 251, 247, .58);
  -webkit-backdrop-filter: blur(24px) saturate(1.4); backdrop-filter: blur(24px) saturate(1.4);
  border: 1px solid rgba(255, 255, 255, .82);
  box-shadow: 0 22px 54px rgba(10, 44, 38, .09), inset 0 1px 0 rgba(255, 255, 255, .92);
  display: flex; flex-direction: column;
}
.card--dark {
  background: linear-gradient(150deg, #123b36 0%, #0c2926 58%, #1e2c27 100%);
  border-color: rgba(255, 255, 255, .14); color: #eaf8f4;
  box-shadow: 0 28px 64px rgba(8, 40, 35, .32), inset 0 1px 0 rgba(255, 255, 255, .14);
}
.card__tag { font-size: 10px; font-weight: 690; letter-spacing: .13em; text-transform: uppercase; color: #0a7c70; }
.card--dark .card__tag { color: #7deddd; }
.card h3 { margin: 12px 0 0; font-size: 22px; line-height: 1.12; font-weight: 680; letter-spacing: -.03em; color: #142f2a; }
.card--dark h3 { color: #f2fbf8; }
.card p { margin: 10px 0 0; font-size: 12.5px; line-height: 1.5; font-weight: 450; color: #5e726c; }
.card--dark p { color: rgba(231, 248, 243, .68); }
.card ul { list-style: none; margin: auto 0 0; padding: 16px 0 0; display: flex; flex-wrap: wrap; gap: 5px; }
.card li { display: inline-flex; align-items: center; gap: 5px; font-size: 10.5px; font-weight: 560; color: #3f5650; background: rgba(255, 255, 255, .55); border: 1px solid rgba(255, 255, 255, .78); border-radius: 99px; padding: 5px 8px 5px 6px; white-space: nowrap; }
.card li .px { width: 13px; height: 13px; color: #0a7a6f; }
.card--dark li { background: rgba(255, 255, 255, .07); border-color: rgba(255, 255, 255, .12); color: rgba(234, 249, 245, .86); }
.card--dark li .px { color: #7deddd; }

.scene { margin-top: 60px; }
.scene:first-of-type { margin-top: 8px; }
.scene__head { display: grid; grid-template-columns: 78px minmax(0, .95fr) minmax(0, 1.05fr); gap: 18px; align-items: start; margin-bottom: 20px; }
.scene__no { font-size: 12px; font-weight: 680; letter-spacing: .04em; color: #0a7c70; padding-top: 7px; font-variant-numeric: tabular-nums; display: flex; align-items: center; gap: 9px; }
.scene__no::after { content: ""; width: 24px; height: 1px; background: rgba(10, 124, 112, .4); }
.scene__title h3 { margin: 0; font-size: clamp(30px, 3.6vw, 42px); line-height: 1.02; font-weight: 700; letter-spacing: -.045em; color: #112b27; }
.scene__title span { display: block; margin-top: 7px; font-size: 11px; font-weight: 620; letter-spacing: .08em; text-transform: uppercase; color: #82928e; }
.scene__txt p { margin: 0; font-size: 14px; line-height: 1.56; font-weight: 450; color: #4d625c; max-width: 600px; }
.scene__txt ul { list-style: none; display: flex; flex-wrap: wrap; gap: 6px; padding: 11px 0 0; margin: 0; }
.scene__txt li { font-size: 10.5px; font-weight: 560; color: #3c534d; background: rgba(255, 255, 255, .5); border: 1px solid rgba(255, 255, 255, .8); padding: 5px 9px; border-radius: 99px; }

.anatomy { display: grid; grid-template-columns: 1fr 1fr; gap: 16px; align-items: start; }
.panel {
  min-width: 0;
  border-radius: 26px; padding: 22px 22px 20px;
  background: rgba(250, 251, 247, .60);
  -webkit-backdrop-filter: blur(26px) saturate(1.45); backdrop-filter: blur(26px) saturate(1.45);
  border: 1px solid rgba(255, 255, 255, .84);
  box-shadow: 0 22px 56px rgba(10, 44, 38, .09), inset 0 1px 0 rgba(255, 255, 255, .92);
}
.panel--wide { grid-column: 1 / -1; }
.panel h3 { margin: 0 0 14px; font-size: 18px; font-weight: 680; letter-spacing: -.025em; color: #16302b; }
.panel h3 small { font-size: 10.5px; font-weight: 600; color: #7f918c; letter-spacing: .08em; text-transform: uppercase; margin-left: 8px; }
.tbl-wrap { overflow-x: auto; margin: 0 -6px; padding: 0 6px; }
table { width: 100%; border-collapse: collapse; min-width: 470px; }
th { text-align: left; padding: 0 10px 9px; font-size: 10px; font-weight: 670; letter-spacing: .09em; text-transform: uppercase; color: #879692; border-bottom: 1px solid rgba(20, 52, 47, .1); }
td { padding: 10px; font-size: 12px; line-height: 1.45; color: #4d625c; border-bottom: 1px solid rgba(20, 52, 47, .065); vertical-align: top; }
tr:last-child td { border-bottom: 0; }
td:first-child { font-weight: 600; color: #243c36; white-space: nowrap; }
td b { font-weight: 620; color: #203a34; }
td code { font-family: 'SFMono-Regular', ui-monospace, monospace; font-size: 10.5px; background: rgba(20, 52, 47, .06); padding: 2px 5px; border-radius: 5px; color: #0b6f65; }

.tokens { display: grid; grid-template-columns: repeat(6, 1fr); gap: 8px; }
.token { padding: 8px; border-radius: 15px; background: rgba(255, 255, 255, .48); border: 1px solid rgba(255, 255, 255, .78); }
.token i { display: block; height: 44px; border-radius: 10px; border: 1px solid rgba(255, 255, 255, .55); box-shadow: inset 0 1px 0 rgba(255, 255, 255, .45), 0 3px 9px rgba(10, 40, 35, .10); }
.token b { display: block; margin-top: 7px; font-size: 10px; font-weight: 630; color: #2d4540; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
.token span { display: block; margin-top: 2px; font-size: 9px; font-weight: 520; color: #8a9995; font-variant-numeric: tabular-nums; }
.metrics { display: grid; grid-template-columns: repeat(4, 1fr); gap: 8px; }
.metric { padding: 14px 13px; border-radius: 16px; background: rgba(255, 255, 255, .46); border: 1px solid rgba(255, 255, 255, .76); }
.metric b { display: block; font-size: 23px; line-height: 1; font-weight: 700; letter-spacing: -.04em; color: #14332d; font-variant-numeric: tabular-nums; }
.metric span { display: block; margin-top: 6px; font-size: 10px; line-height: 1.35; font-weight: 520; color: #7c8d88; }
.notes { margin: 0; padding: 0; list-style: none; display: grid; grid-template-columns: 1fr 1fr; gap: 8px 18px; }
.notes li { position: relative; padding-left: 14px; font-size: 12px; line-height: 1.5; color: #52655f; }
.notes li::before { content: ""; position: absolute; left: 0; top: 7px; width: 5px; height: 5px; border-radius: 50%; background: #2ac7b3; box-shadow: 0 0 6px rgba(42, 199, 179, .55); }
.notes b { font-weight: 630; color: #233c36; }

.footer { margin-top: 96px; padding: 34px 0 42px; border-top: 1px solid rgba(20, 52, 47, .1); display: flex; align-items: center; gap: 18px; flex-wrap: wrap; }
.footer__brand { display: flex; align-items: center; gap: 10px; font-size: 12px; font-weight: 620; color: #334b45; }
.footer__brand .brand__mark { width: 28px; height: 28px; border-radius: 9px; }
.footer__brand .brand__mark .px { width: 15px; height: 15px; }
.footer__links { display: flex; gap: 16px; margin-left: auto; font-size: 11.5px; font-weight: 550; color: #5f736d; flex-wrap: wrap; }
.footer__links a:hover { color: #0a786d; }
.footer small { width: 100%; font-size: 10.5px; color: #8d9b97; line-height: 1.5; }

@media (max-width: 1000px) {
  .hero { grid-template-columns: 1fr; gap: 30px; padding-top: 56px; }
  .pass { max-width: 460px; }
  .thesis { grid-template-columns: 1fr; }
  .card { min-height: 0; }
  .card ul { margin-top: 16px; }
  .anatomy { grid-template-columns: 1fr; }
  .tokens { grid-template-columns: repeat(3, 1fr); }
  .metrics { grid-template-columns: repeat(2, 1fr); }
  .scene__head { grid-template-columns: 54px 1fr; }
  .scene__txt { grid-column: 2; margin-top: -4px; }
  .sec-head { flex-direction: column; align-items: flex-start; }
  .sec-head__aside { text-align: left; max-width: none; }
}
@media (max-width: 720px) {
  .wrap, .top { width: calc(100% - 28px); }
  .top { gap: 8px; padding: 6px 6px 6px 8px; }
  .brand small, .top__links { display: none; }
  .top__cta { margin-left: auto; height: 34px; padding: 0 12px; font-size: 11px; }
  .hero { padding-top: 42px; }
  h1 { font-size: 72px; }
  .hero__lead { font-size: 16px; }
  .frame { border-radius: 17px; }
  .shot-cap { flex-direction: column; align-items: flex-start; gap: 3px; padding-top: 10px; }
  .sec { padding-top: 66px; }
  .scene { margin-top: 44px; }
  .scene__head { grid-template-columns: 1fr; gap: 8px; }
  .scene__no { padding-top: 0; }
  .scene__txt { grid-column: 1; }
  .scene__txt li { font-size: 10px; }
  .panel { padding: 18px 15px 15px; border-radius: 22px; }
  .tokens { grid-template-columns: repeat(2, 1fr); }
  .notes { grid-template-columns: 1fr; }
  .footer { margin-top: 64px; }
  .footer__links { margin-left: 0; }
}
"""

FIGURES = [
    {
        'no': '01', 'id': 'desk', 'title': 'Стол', 'sub': 'Одно окно, одна лента, одна полка',
        'text': 'Вместо рабочего стола из плавающих окон — спокойная сцена: окно «Файлы» слева, инспектор и мини-полка справа, нижняя лента с приложениями, задачей, медиа и временем. Сверху — капсула глобального меню, которая не спорит с окном за внимание.',
        'bullets': ['Глобальное меню в капсуле', 'Файлы + инспектор', 'Боковая полка', 'Лента: рабочие кнопки и пиксельные глифы', 'Кнопки окна в духе Windows 11'],
    },
    {
        'no': '02', 'id': 'menu', 'title': 'Капля', 'sub': 'Кнопка не открывает меню — она становится им',
        'text': '«⋯» в шапке окна остаётся на месте: из неё вытягивается жидкая капля, кнопка худеет, круг становится крестиком, а строки проявляются внутри той же формы. Это не отдельная панель поверх интерфейса, а продолжение кнопки.',
        'bullets': ['Шея-капля между кнопкой и листом', 'Пружина с перелётом', 'Четыре действия вместо вложенных меню', 'Закрытие по Esc и клику'],
    },
    {
        'no': '03', 'id': 'cmd', 'title': 'Команды', 'sub': 'Живая строка поиска и действий',
        'text': 'Команды открываются из капсулы, консоли или по ⌘K. Поле сразу в фокусе: ввод фильтрует 16 команд по словам, для файла подтягиваются связанные действия, а стрелки и мышь меняют строку и превью справа. Enter выполняет команду — файл открывает стол с тостом, действие показывает уведомление, переход меняет сцену. Один слой заменяет поиск, контекстное меню и быстрый переход, не уводя с текущего окна.',
        'bullets': ['Реальный ввод и фильтр', 'Стрелки, Enter, Esc', 'Превью и связанные действия', 'Уведомления и переходы'],
    },
    {
        'no': '04', 'id': 'curtain', 'title': 'Шторка', 'sub': 'Один лист вместо трёх центров',
        'text': 'Пульт, полка и уведомления живут в одном листе, который выезжает из верхнего края. Точка роста считается от нажатой кнопки — шестерёнки, часов или шторки под капсулой. Три колонки читаются одним взглядом: переключатели и ползунки слева, файлы и медиа в центре, уведомления справа. Плитки переключаются, свёртка — по Esc, кнопке или клику по фону.',
        'bullets': ['Рост из своей кнопки', 'Пульт: Wi-Fi, Bluetooth, AirDrop, Фокус', 'Полка: файлы, dropzone, медиа', 'Уведомления и «Показать ещё»'],
    },
    {
        'no': '05', 'id': 'stage', 'title': 'Сцена', 'sub': 'Лента становится живым плеером',
        'text': 'Нажатие на play не открывает плеер-окно, а перестраивает весь стол: оболочка ленты 793.5×60 перетекает в транспорт-капсулу 940×74 и уступает место плееру с обложкой, перемоткой, громкостью и очередью из пяти треков. Трек выбирается кликом, время идёт, в конце включается следующий; Space, стрелки, M и Q работают с клавиатуры. Через 5 секунд бездействия сцена приглушается и просыпается от мыши. Возврат — Esc, кнопка, клик по фону или свайп вниз; трек и позиция остаются в ленте.',
        'bullets': ['Морф ленты в транспорт: 0.5 с', 'Живой плеер: очередь, перемотка, громкость', 'Бездействие и пробуждение мышью', 'Свайп вниз и сохранение состояния'],
    },
    {
        'no': '06', 'id': 'spaces', 'title': 'Потоки', 'sub': 'Потоки по задачам, а не по приложениям',
        'text': 'Обзор окон переосмыслен как три потока по задачам: «Смета 2027» (файлы, заметки, числа), «Тихий шум» (холст, музыка, диалог) и «Ночь» (сцена, диалог, файлы). Активный поток подсвечен и подписан в ленте. Переключение — [ и ], Alt+стрелки, горизонтальное колесо или свайп; Cmd+Tab остаётся браузеру и ОС. «Открыть» и клик по окну ведут на стол с выбранным потоком.',
        'bullets': ['Три потока по задачам', 'Миниатюры живых окон', 'Клавиши, колесо и свайп', 'Новое окно и открытие потока'],
    },
    {
        'no': '07', 'id': 'chat', 'title': 'Диалог', 'sub': 'ИИ поднимается из своей кнопки',
        'text': 'Диалог QAH — не отдельное приложение, а капсула, которая вырастает из кнопки-искры в ленте. В шапке видно, что он «видит 3 файла и работает локально». Поле ввода живое: Enter отправляет вопрос, ответ появляется сразу и подбирается по смыслу, чипы подставляют готовые запросы. Текст пользователя выводится безопасно, без HTML. Низ капсулы соединён с кнопкой жидкой шеей.',
        'bullets': ['Якорь к кнопке-искре', 'Живой ввод и локальные ответы', 'Чипы-подсказки и безопасный текст', 'Фокус в поле при открытии'],
    },
]

figs_html = []
for f in FIGURES:
    img = f"shots/qah-{f['id'] if False else ''}"
    n = f['no']
    bullets = ''.join(f'<li>{b}</li>' for b in f['bullets'])
    figs_html.append(f'''
  <article class="scene" id="{f['id']}">
    <div class="scene__head">
      <div class="scene__no">{f['no']}</div>
      <div class="scene__title"><h3>{f['title']}</h3><span>{f['sub']}</span></div>
      <div class="scene__txt"><p>{f['text']}</p><ul>{bullets}</ul></div>
    </div>
    <figure class="frame"><img src="shots/qah-{n}.png" width="1920" height="1080" loading="lazy" alt="Сцена {f['no']} — {f['title']}: {f['sub']}"></figure>
    <div class="shot-cap"><span><b>Сцена {f['no']} · {f['title']}</b> — {f['sub']}</span><span>1920 × 1080 · живой прототип в qah.html</span></div>
  </article>''')

TEMPLATE = r'''<!DOCTYPE html>
<html lang="ru">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Поток — концепция QAH/COS</title>
<style>%%CSS%%</style>
</head>
<body>
<div id="sprite" style="position:absolute;width:0;height:0;overflow:hidden">%%ICONS%%</div>

<header class="top">
  <a class="brand" href="#top">
    <span class="brand__mark"><svg class="px" aria-hidden="true"><use href="#px-q"/></svg></span>
    QAH <small>· Поток</small>
  </a>
  <nav class="top__links">
    <a href="#idea">Идея</a>
    <a href="#scenes">Сцены</a>
    <a href="#anatomy">Анатомия</a>
  </nav>
  <a class="top__cta" href="qah.html">Живой прототип <svg class="ui" aria-hidden="true"><use href="#u-arrow-ur"/></svg></a>
</header>

<main class="wrap" id="top">
  <section class="hero">
    <div>
      <span class="kicker"><i></i>QAH/COS · концепция интерфейса · январь 2027</span>
      <h1>По<span>ток</span></h1>
      <p class="hero__lead">Рабочий стол, где всё вытекает из одного места: <b>кнопка становится меню</b>, <b>лента сворачивается в живую сцену</b>, а <b>диалог поднимается из своей кнопки</b>. Удобство macOS — без её оболочки: своя структура, живое стекло, монохромные пиксельные глифы и рабочие состояния, а не статичные макеты.</p>
      <div class="hero__actions">
        <a class="btn btn--primary" href="qah.html">Открыть живой прототип <svg class="ui" aria-hidden="true"><use href="#u-arrow-ur"/></svg></a>
        <a class="btn btn--ghost" href="#scenes">Смотреть семь сцен</a>
        <a class="btn btn--ghost" href="QAH.md">Обоснование</a>
      </div>
    </div>
    <aside class="pass">
      <div class="pass__cap"><b>Паспорт концепции</b><span>QAH · Flow</span></div>
      <div class="pass__grid">
        <div class="pass__cell"><b>1920×1080</b><span>поле макета</span></div>
        <div class="pass__cell"><b>7</b><span>состояний стола</span></div>
        <div class="pass__cell"><b>58</b><span>глифов: пиксель + линия</span></div>
        <div class="pass__cell"><b>0</b><span>внешних библиотек</span></div>
      </div>
      <div class="pass__flow">
        <div><i>01</i> кнопка → капля → меню <em>жидкая шея</em></div>
        <div><i>02</i> лента → сцена <em>живой плеер</em></div>
        <div><i>03</i> верх → шторка <em>из своей кнопки</em></div>
        <div><i>04</i> искра → диалог <em>локальный ИИ</em></div>
      </div>
    </aside>
  </section>

  <figure class="hero-shot">
    <div class="frame"><img src="shots/qah-01.png" width="1920" height="1080" fetchpriority="high" alt="Поток — рабочий стол: окно «Файлы», инспектор, правая полка, верхняя капсула и нижняя лента"></div>
    <div class="shot-cap"><span><b>Стол</b> — тёплые волны, живое стекло, монохромные пиксельные глифы</span><span>1920 × 1080</span></div>
  </figure>

  <section class="sec" id="idea">
    <div class="sec-head">
      <div class="sec-head__l">
        <span class="sec-num">01 · Идея</span>
        <h2>Взять удобство,<br>а не оболочку</h2>
        <p class="sec-lead">macOS удобен привычками: глобальное меню, поиск, обзор окон, быстрый пульт, медиа-контроль. Но его визуальная структура — Dock, Finder, Spotlight, Mission Control — остаётся узнаваемой копией. «Поток» сохраняет привычки и меняет конструкцию.</p>
      </div>
      <div class="sec-head__aside">Превью ниже — реальные состояния одного живого прототипа <b>qah.html</b> в разрешении 1920×1080.</div>
    </div>
    <div class="thesis">
      <article class="card">
        <span class="card__tag">Удобство macOS</span>
        <h3>Привычки остаются</h3>
        <p>Глобальное меню, поиск и действия, обзор окон, быстрый пульт, медиа-контроль и ИИ-помощник — всё на своих местах. Меняется не доступ к функциям, а форма, из которой они появляются.</p>
        <ul>
          <li><svg class="px"><use href="#px-file"/></svg>меню сверху</li>
          <li><svg class="px"><use href="#px-folder"/></svg>поиск ⌘K</li>
          <li><svg class="px"><use href="#px-brush"/></svg>обзор окон</li>
          <li><svg class="px"><use href="#px-gear"/></svg>быстрый пульт</li>
          <li><svg class="px"><use href="#px-speaker"/></svg>медиа</li>
          <li><svg class="px"><use href="#px-note"/></svg>ИИ</li>
        </ul>
      </article>
      <article class="card card--dark">
        <span class="card__tag">Структура «Потока»</span>
        <h3>Новая конструкция</h3>
        <p>Верхняя капсула-остров, окно-стол с инспектором и полкой, нижняя лента-капсула, шторка из верхнего края, пространства-потоки. Никаких красных, жёлтых и зелёных кружков — только кнопки окна в духе Windows 11.</p>
        <ul>
          <li><svg class="px"><use href="#px-q"/></svg>капсула сверху</li>
          <li><svg class="px"><use href="#px-launcher"/></svg>лента снизу</li>
          <li><svg class="px"><use href="#px-gauge"/></svg>сцена</li>
          <li><svg class="px"><use href="#px-disk"/></svg>шторка</li>
          <li><svg class="px"><use href="#px-terminal"/></svg>потоки</li>
          <li><svg class="px"><use href="#px-power"/></svg>диалог</li>
        </ul>
      </article>
      <article class="card">
        <span class="card__tag">Из референс-промптов</span>
        <h3>Жидкая механика</h3>
        <p>«Кнопка становится меню» даёт каплю с шеей и пружиной. Второй референс — морфящуюся панель задач — превращается в сцену, верхнюю шторку и компактный ИИ-диалог у ленты.</p>
        <ul>
          <li>капля</li>
          <li>шея</li>
          <li>пружина</li>
          <li>капсула</li>
          <li>сцена</li>
          <li>шторка</li>
          <li>диалог</li>
        </ul>
      </article>
    </div>
  </section>

  <section class="sec" id="scenes">
    <div class="sec-head">
      <div class="sec-head__l">
        <span class="sec-num">02 · Сцены</span>
        <h2>Семь состояний<br>одного стола</h2>
        <p class="sec-lead">Каждая сцена — не отдельный макет, а живое состояние прототипа: откройте <b>qah.html</b>. <code>Esc</code> закрывает верхний слой, «Назад» браузера возвращает предыдущий, клавиша <code>?</code> открывает панель сценариев (цифры 1–7 работают только в ней). В режиме съёмки добавьте <code>?capture=1</code>.</p>
      </div>
      <div class="sec-head__aside">Клик по «Живому прототипу» открывает интерактивную версию с масштабированием под окно браузера.</div>
    </div>
    %%FIGURES%%
  </section>

  <section class="sec" id="anatomy">
    <div class="sec-head">
      <div class="sec-head__l">
        <span class="sec-num">03 · Анатомия</span>
        <h2>Что взято и что придумано</h2>
        <p class="sec-lead">Короткая карта решений: от привычек macOS к собственной структуре, от двух референсов к конкретным состояниям прототипа. Ниже — метрики, палитра и честный список ассетов.</p>
      </div>
    </div>

    <div class="anatomy">
      <section class="panel">
        <h3>Удобство остаётся <small>оболочка меняется</small></h3>
        <div class="tbl-wrap">
        <table>
          <thead><tr><th>Привычка macOS</th><th>Как это работает в «Потоке»</th></tr></thead>
          <tbody>
            <tr><td>Глобальное меню</td><td>Верхняя капсула-остров: знак Q, разделы «Файлы · Правка · Вид · Окно · Помощь», поиск и статус <b>87%</b> в одном стеклянном слое.</td></tr>
            <tr><td>Spotlight</td><td><b>Команды</b> (⌘K): настоящий ввод, фильтр по словам, стрелки и Enter, живое превью и действия. Файл открывает стол с тостом, «Поделиться» оставляет строку открытой.</td></tr>
            <tr><td>Mission Control</td><td><b>Потоки</b> — не сетка окон, а три потока по задачам: «Смета 2027», «Тихий шум», «Ночь». Переключение — <code>[</code>/<code>]</code>, Alt+стрелки, колесо или свайп; Cmd+Tab не перехватывается.</td></tr>
            <tr><td>Пункт управления</td><td><b>Шторка</b> из верхнего края: пульт, полка и уведомления в одном листе.</td></tr>
            <tr><td>Dock</td><td><b>Лента</b>: рабочие кнопки приложений, задачи, медиа, ИИ и часов с подсказками и активными кольцами. Play превращает ленту в <b>Сцену</b>, а состояние плеера возвращается в неё.</td></tr>
            <tr><td>Окно Finder</td><td><b>Файлы</b>: список, инспектор с превью и боковая мини-полка. Кнопки окна — сворачивание, квадрат, крестик в духе Windows 11.</td></tr>
          </tbody>
        </table>
        </div>
      </section>

      <section class="panel">
        <h3>Из промптов <small>механика, не картинка</small></h3>
        <div class="tbl-wrap">
        <table>
          <thead><tr><th>Приём</th><th>Где в прототипе</th><th>Деталь</th></tr></thead>
          <tbody>
            <tr><td>Кнопка → меню</td><td><b>Капля</b> (сцена 02)</td><td>Триггер «⋯» остаётся кругом, лист 284×304 вытекает слева, шея и пружина <code>cubic-bezier(.2,1.32,.3,1)</code>, закрытие по Esc.</td></tr>
            <tr><td>Лента → сцена</td><td><b>Сцена</b> (сцена 05)</td><td>Лента перетекает в транспорт 940×74. Внутри — живой плеер: 5 треков, перемотка, громкость, пауза, автопереход, бездействие и свайп вниз. Часы живые; 18:44 — только для съёмки.</td></tr>
            <tr><td>Верхняя панель-нотч</td><td><b>Шторка</b> (сцена 04)</td><td>Один лист 1280×652: пульт и ползунки, полка файлов и медиа, уведомления. Захват сверху, «Свернуть esc».</td></tr>
            <tr><td>Компактный ИИ</td><td><b>Диалог</b> (сцена 07)</td><td>Капсула 456×620 вырастает из кнопки-искры; шея соединяет её с кнопкой. Ввод и ответы работают локально, чипы подставляют вопросы, HTML не исполняется.</td></tr>
          </tbody>
        </table>
        </div>
      </section>

      <section class="panel panel--wide">
        <h3>Палитра и стекло</h3>
        <div class="tokens">
          <div class="token"><i style="background:#0C8578"></i><b>Аврора</b><span>#0C8578</span></div>
          <div class="token"><i style="background:#2AC7B3"></i><b>Светлая бирюза</b><span>#2AC7B3</span></div>
          <div class="token"><i style="background:#E07A55"></i><b>Тёплый коралл</b><span>#E07A55</span></div>
          <div class="token"><i style="background:#123A35"></i><b>Чернила</b><span>#123A35</span></div>
          <div class="token"><i style="background:#F4F1EA"></i><b>Бумага</b><span>#F4F1EA</span></div>
          <div class="token"><i style="background:linear-gradient(135deg, rgba(250,251,247,.86), rgba(250,251,247,.5));backdrop-filter:blur(4px)"></i><b>Живое стекло</b><span>blur 26–48 · saturate 1.5–1.7</span></div>
        </div>
      </section>

      <section class="panel">
        <h3>Метрики</h3>
        <div class="metrics">
          <div class="metric"><b>1920×1080</b><span>поле всех семи сцен</span></div>
          <div class="metric"><b>8 px</b><span>базовая сетка отступов</span></div>
          <div class="metric"><b>13–34 px</b><span>радиусы капсул и окон</span></div>
          <div class="metric"><b>87</b><span>автопроверок UX, a11y и клавиатуры</span></div>
        </div>
      </section>

      <section class="panel">
        <h3>Управление прототипом</h3>
        <div class="tbl-wrap">
        <table>
          <thead><tr><th>Действие</th><th>Что происходит</th></tr></thead>
          <tbody>
            <tr><td>? или F1</td><td>Открыть скрытую панель сценариев; цифры 1–7 работают только в ней</td></tr>
            <tr><td>Esc</td><td>Закрыть верхний элемент стека: панель, команды, сцену или шторку</td></tr>
            <tr><td>«Назад» браузера</td><td>Вернуть предыдущий слой: сцена → лента, команды → сцена</td></tr>
            <tr><td>⌘K / Ctrl K</td><td>Открыть или закрыть «Команды»; ↑↓ выбрать, Enter выполнить</td></tr>
            <tr><td>«⋯» в окне</td><td>Капля: открыть или закрыть меню действий</td></tr>
            <tr><td>Play в ленте</td><td>Живая сцена: Space — пауза, ←→ ±5 с, ↑↓ громкость, M — звук, Q — очередь</td></tr>
            <tr><td>Сцена: фон / свайп вниз</td><td>Свернуть сцену; трек и время сохраняются в ленте</td></tr>
            <tr><td>[ / ] или Alt+←→</td><td>Переключить поток в «Потоках»; также колесо и свайп</td></tr>
            <tr><td>Искра в ленте</td><td>Диалог QAH: Enter отправляет, чипы подставляют вопрос</td></tr>
            <tr><td>Пуск / задача / заметки</td><td>Открыть «Потоки»; заметки и холст — сразу на своём потоке</td></tr>
          </tbody>
        </table>
        </div>
      </section>

      <section class="panel panel--wide">
        <h3>Честно об ассетах</h3>
        <ul class="notes">
          <li><b>Шрифт:</b> Inter Variable (SIL Open Font License 1.1), кириллица и оптический размер.</li>
          <li><b>Обои и обложка:</b> оригинальные, сгенерированы для «Потока»; цветные градиенты — это контент-превью, а не иконки.</li>
          <li><b>12 пиксельных глифов:</b> из набора ядра QAH (kernel/src/icons.rs, через dock.html): note, brush, folder, terminal, gear, gauge, disk, power, speaker, launcher, file, q.</li>
          <li><b>46 линейных глифов:</b> нарисованы для этой концепции как монохромный UI-набор; цветные иконки не используются.</li>
          <li><b>Кнопки окна:</b> сворачивание, квадрат и крестик в духе Windows 11 перерисованы; красный, жёлтый и зелёный круги macOS отсутствуют.</li>
          <li><b>Стекло и доступность:</b> живое стекло собрано на CSS backdrop-filter, размытие включено только у активного слоя; есть непрозрачный запасной фон и режим prefers-reduced-motion. Вторичный текст проходит контраст 4.5:1.</li>
          <li><b>Границы:</b> это дизайн-концепт и веб-прототип, а не финальная оболочка QAH/COS. Плеер визуальный и не воспроизводит звук; команды, потоки и диалог работают локально и не меняют реальные файлы. Для реальной ОС нужен композитор с размытием фона.</li>
        </ul>
      </section>
    </div>
  </section>

  <footer class="footer">
    <div class="footer__brand">
      <span class="brand__mark"><svg class="px" aria-hidden="true"><use href="#px-q"/></svg></span>
      QAH/COS · «Поток»
    </div>
    <div class="footer__links">
      <a href="qah.html">Живой прототип</a>
      <a href="QAH.md">Обоснование</a>
      <a href="https://github.com/kotiky39-star/allrustos">allrustos на GitHub</a>
    </div>
    <small>Концепт интерфейса для QAH/COS, январь 2027. Все торговые марки принадлежат их владельцам; ассеты Apple не используются.</small>
  </footer>
</main>
</body>
</html>
'''

html = TEMPLATE.replace('%%CSS%%', CSS).replace('%%ICONS%%', ICONS).replace('%%FIGURES%%', ''.join(figs_html))
out = os.path.join(ROOT, 'qah-gallery.html')
open(out, 'w', encoding='utf-8').write(html)
print('qah-gallery.html written:', len(html), 'chars')
