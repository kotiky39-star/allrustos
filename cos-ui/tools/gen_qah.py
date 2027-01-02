# Генератор живого прототипа «Поток» для QAH/COS.
# Собирает qah.html: интерактивный экран 1920×1080 с семью состояниями.
import os

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ICONS = open(os.path.join(ROOT, 'qah-assets', 'icons.svg'), encoding='utf-8').read()


def ui(name, cls=''):
    c = f' {cls}' if cls else ''
    return f'<svg class="ui{c}" aria-hidden="true"><use href="#{name}"/></svg>'


def px(name, cls=''):
    c = f' {cls}' if cls else ''
    return f'<svg class="px{c}" aria-hidden="true"><use href="#{name}"/></svg>'


def sheet(rows=8, selected=3):
    out = ['<div class="sheet"><div class="sheet__bar"><i></i><i></i><i></i><b>Смета 2027</b><em>Лист 1</em></div><div class="sheet__table">']
    out.append('<div class="sheet__tr sheet__tr--h"><span></span><span></span><span></span><span></span></div>')
    for i in range(rows):
        cls = ' sheet__tr--on' if i == selected else ''
        out.append(f'<div class="sheet__tr{cls}"><span></span><span></span><span></span><span></span></div>')
    out.append('</div></div>')
    return ''.join(out)


cap = f'''<header class="cap">
  <span class="cap__q">{px('px-q')}</span>
  <span class="cap__app">Файлы</span>
  <nav class="cap__menu" aria-label="Меню приложения"><span>Правка</span><span>Вид</span><span>Окно</span><span>Помощь</span></nav>
  <span class="cap__sep"></span>
  <button class="cap__search" data-toggle="cmd" title="Поиск и команды">{ui('u-search')}<b>Поиск и команды</b><span class="kbd">⌘K</span></button>
  <span class="cap__sep"></span>
  <div class="cap__status" title="Сеть и питание">{ui('u-wifi')}{ui('u-battery')}<b>87%</b></div>
</header>'''

menu_drop = f'''<div class="menu-drop" role="menu" aria-label="Действия с папкой">
  <div class="menu-drop__head">{ui('u-layers')}<span>Действия</span><span class="kbd">esc</span></div>
  <button class="menu-item" role="menuitem"><span class="menu-item__ic">{ui('u-folder-plus')}</span><span class="menu-item__txt"><b>Новая папка</b><span>Внутри «Документов»</span></span><span class="menu-item__key">⌘N</span></button>
  <button class="menu-item menu-item--warm" role="menuitem"><span class="menu-item__ic">{ui('u-import')}</span><span class="menu-item__txt"><b>Импорт файлов</b><span>Выбрать или перетащить</span></span><span class="menu-item__key">⌘I</span></button>
  <button class="menu-item" role="menuitem"><span class="menu-item__ic">{ui('u-share')}</span><span class="menu-item__txt"><b>Поделиться папкой</b><span>Ссылка для команды</span></span><span class="menu-item__key">⌘↗</span></button>
  <button class="menu-item" role="menuitem"><span class="menu-item__ic">{ui('u-bookmark')}</span><span class="menu-item__txt"><b>Закрепить в полке</b><span>Будет под рукой на столе</span></span></button>
  <div class="menu-drop__foot"><i></i>кнопка перетекла в меню — без отдельного окна</div>
</div>'''

files = [
    ('Смета 2027.numbers', '1 янв. 2027, 17:55', '248 КБ', 'Таблица Numbers', 'f-ic--num', 'px-file', True),
    ('Концепция интерфейса.key', '30 дек. 2026, 20:15', '14,2 МБ', 'Презентация Keynote', 'f-ic--key', 'px-file', False),
    ('Техзадание.pdf', '29 дек. 2026, 16:40', '1,8 МБ', 'Документ PDF', 'f-ic--pdf', 'px-file', False),
    ('Заметки.txt', '27 дек. 2026, 12:20', '4 КБ', 'Текст', '', 'px-note', False),
    ('Скриншот 2027-01-01.png', '1 янв. 2027, 17:42', '2,1 МБ', 'Изображение PNG', 'f-ic--img', 'px-brush', False),
    ('Архив.zip', '20 дек. 2026, 10:08', '48,7 МБ', 'Архив ZIP', 'f-ic--zip', 'px-disk', False),
    ('README.md', '18 дек. 2026, 08:30', '6 КБ', 'Текст MD', '', 'px-file', False),
    ('План запуска.pdf', '14 дек. 2026, 11:05', '920 КБ', 'Документ PDF', 'f-ic--pdf', 'px-file', False),
    ('Афиша «Тихий шум».png', '9 дек. 2026, 19:20', '4,4 МБ', 'Изображение PNG', 'f-ic--img', 'px-brush', False),
    ('Отчёт за декабрь.pdf', '12 дек. 2026, 09:55', '1,1 МБ', 'Документ PDF', 'f-ic--pdf', 'px-file', False),
]
file_rows = []
for name, date, size, typ, mod, icon, sel in files:
    file_rows.append(
        f'<button class="file-row{" is-sel" if sel else ""}">'
        f'<span class="f-name"><span class="f-ic {mod}">{px(icon)}</span><b>{name}</b></span>'
        f'<span class="f-date">{date}</span><span class="f-size">{size}</span><span class="f-type">{typ}</span>'
        f'<span class="f-chev">{ui("u-chev-right")}</span></button>'
    )
file_rows = ''.join(file_rows)

app = f'''<section class="app" aria-label="Окно Файлы" tabindex="-1">
  <div class="app__bg"></div><div class="app__beam"></div>
  <header class="app__head">
    <div class="head-left">
      <div class="app-ic">{px('px-folder')}</div>
      <div class="head-title"><b>Файлы</b><span>Документы · 13 объектов</span></div>
      <div class="head-nav">
        <button class="nav-btn" title="Назад">{ui('u-chev-left')}</button>
        <button class="nav-btn is-off" title="Вперёд">{ui('u-chev-right')}</button>
      </div>
    </div>
    <div class="head-right">
      <button class="head-search" data-toggle="cmd">{ui('u-search')}<span>Найти в файлах</span><span class="kbd">⌘K</span></button>
      <div class="morph">
        <div class="morph__neck"></div>
        {menu_drop}
        <button type="button" class="morph__trigger" id="qah-menu-trigger" data-toggle="menu" aria-expanded="false" aria-label="Действия" data-tip="Действия с папкой">
          {ui('u-more', 'ic-more')}{ui('u-x', 'ic-close')}
        </button>
      </div>
      <div class="wc">
        <button type="button" class="wc-btn" data-tip="Свернуть окно" aria-label="Свернуть окно">{ui('u-minus')}</button>
        <button type="button" class="wc-btn" data-tip="Развернуть окно" aria-label="Развернуть окно">{ui('u-window')}</button>
        <button type="button" class="wc-btn wc-btn--close js-desk" data-tip="Закрыть · Esc" aria-label="Закрыть окно">{ui('u-x')}</button>
      </div>
    </div>
  </header>
  <div class="places">
    <span class="places__label">Места</span>
    <button class="chip is-on">{ui('u-folder')}Документы<span class="count">13</span></button>
    <button class="chip">{ui('u-clock')}Недавние</button>
    <button class="chip">{ui('u-import')}Загрузки</button>
    <button class="chip">{ui('u-share')}Общие</button>
    <button class="chip">{ui('u-trash')}Корзина</button>
    <div class="places__meta"><span class="dot"></span><span>Индекс готов</span><button class="sort-pill">{ui('u-sort')}Сначала новые</button></div>
  </div>
  <div class="app__body">
    <div class="files">
      <div class="group-label">Сегодня в работе <span>10 файлов · папка «Документы»</span></div>
      <div class="list-head"><span>Имя</span><span>Изменён</span><span>Размер</span><span>Тип</span><span></span></div>
      {file_rows}
    </div>
    <aside class="inspector" aria-label="Сведения о файле">
      <div class="insp-prev">{sheet(7, 3)}</div>
      <div class="insp-info">
        <div class="insp-title"><span class="dot"></span><b>Смета 2027.numbers</b></div>
        <div class="insp-sub">Таблица · 248 КБ · изменена 17:55</div>
        <div class="insp-rows">
          <div class="insp-row"><span>Тип</span><b>Таблица Numbers</b></div>
          <div class="insp-row"><span>Расположение</span><b>Документы</b></div>
          <div class="insp-row"><span>Изменён</span><b>1 янв. 2027, 17:55</b></div>
        </div>
        <div class="insp-actions">
          <button class="btn btn--primary">Открыть {ui('u-arrow-ur')}</button>
          <button class="btn btn--ghost btn--icon" title="Поделиться">{ui('u-share')}</button>
          <button class="btn btn--ghost btn--icon" title="В полку">{ui('u-bookmark')}</button>
        </div>
      </div>
    </aside>
  </div>
  <footer class="app__foot"><span>Выбран <b>1</b> из 13 объектов</span><span><b>382,4 ГБ</b> свободно · индекс обновлён 2 мин назад</span></footer>
</section>'''

peek = f'''<aside class="peek" aria-label="Полка и день">
  <div class="day-mini"><b>Сб, 2 января</b><span>{ui('u-cloud')} −3°</span></div>
  <div class="shelf-mini">
    <div class="sm-head"><b>Полка</b><span>3 файла</span></div>
    <button class="sm-file"><span class="sm-file__ic">{px('px-file')}</span><span class="sm-file__txt"><b>Смета 2027.numbers</b><span>248 КБ · сейчас</span></span></button>
    <button class="sm-file sm-file--warm"><span class="sm-file__ic">{px('px-brush')}</span><span class="sm-file__txt"><b>Афиша «Тихий шум»</b><span>PNG · 4,4 МБ</span></span></button>
    <button class="sm-file"><span class="sm-file__ic">{px('px-note')}</span><span class="sm-file__txt"><b>Концепция интерфейса</b><span>14,2 МБ · 30 дек.</span></span></button>
    <div class="sm-drop">{ui('u-plus')}Перетащите файл на полку</div>
  </div>
</aside>'''

ribbon = f'''<nav class="ribbon" aria-label="Поток — панель задач">
  <button type="button" class="rb-launch" data-toggle="spaces" aria-expanded="false" aria-label="Пуск — все потоки" data-tip="Пуск · все потоки">{px('px-launcher')}</button>
  <div class="rb-apps">
    <button type="button" class="rb-app rb-app--files is-on" data-state="desk" aria-label="Файлы — открыть стол" data-tip="Файлы">{px('px-folder')}<i class="rb-run"></i></button>
    <button type="button" class="rb-app rb-app--notes" data-flow="work" aria-label="Заметки — поток «Смета 2027»" data-tip="Заметки · план на неделю">{px('px-note')}<i class="rb-run"></i></button>
    <button type="button" class="rb-app rb-app--canvas" data-flow="quiet" aria-label="Холст — поток «Тихий шум»" data-tip="Холст · афиша «Тихий шум»">{px('px-brush')}</button>
    <button type="button" class="rb-app rb-app--music" data-state="stage" aria-label="Музыка — открыть сцену" data-tip="Музыка · сцена">{px('px-speaker')}<i class="rb-run"></i></button>
    <button type="button" class="rb-app rb-app--console" data-toggle="cmd" aria-expanded="false" aria-label="Команды — поиск" data-tip="Команды · ⌘K">{px('px-terminal')}</button>
    <button type="button" class="rb-app rb-app--settings" data-toggle="curtain" aria-expanded="false" aria-label="Настройки — шторка" data-tip="Настройки · пульт">{px('px-gear')}</button>
  </div>
  <span class="rb-sep"></span>
  <button type="button" class="rb-task" data-toggle="spaces" aria-expanded="false" aria-label="Все окна и потоки" data-tip="Поток «Смета 2027» · все окна">{px('px-file')}<span data-flow-label>Смета 2027</span>{ui('u-chev-down')}</button>
  <span class="rb-sep"></span>
  <div class="rb-media">
    <span class="rb-cover"><span class="rb-playing" aria-hidden="true"><i></i><i></i><i></i></span></span>
    <div class="rb-media__txt"><b data-rb-title>Тёплый шум</b><span data-rb-sub>Kepler · 1:42</span></div>
    <button type="button" class="rb-play" data-toggle="stage" aria-expanded="false" aria-label="Открыть сцену" data-tip="Открыть сцену · Space">{ui('u-play')}</button>
  </div>
  <button type="button" class="rb-ai" data-toggle="chat" aria-expanded="false" aria-label="Диалог QAH" data-tip="Диалог QAH">{ui('u-spark')}</button>
  <span class="rb-sep"></span>
  <button type="button" class="rb-time" data-toggle="curtain" aria-expanded="false" aria-label="Шторка — пульт и уведомления" data-tip="Шторка · пульт и уведомления"><b data-clock>18:44</b><span data-date>сб, 2 янв.</span></button>
</nav>'''

cmd = f'''<section class="cmd" role="dialog" aria-label="Поиск и команды" tabindex="-1">
  <div class="cmd__head">
    <span class="cmd__q">{px('px-q')}</span>{ui('u-search')}
    <input class="cmd__query" id="qah-cmd-input" type="text" value="смета" placeholder="Файлы, действия, приложения…" autocomplete="off" spellcheck="false" aria-label="Поиск и команды" aria-controls="qah-cmd-results">
    <span class="cmd__esc"><span class="kbd">esc</span>закрыть</span>
  </div>
  <div class="cmd__body">
    <div class="cmd__left" id="qah-cmd-results" role="listbox" aria-label="Результаты поиска"></div>
    <aside class="cmd__preview" id="qah-cmd-preview" aria-label="Предпросмотр">
      <div class="cmd-prev__card">
        <div class="cmd-prev__sheet">{sheet(8, 3)}</div>
        <div class="cmd-prev__meta"><b id="qah-cmd-meta-title">Смета 2027.numbers</b><span id="qah-cmd-meta-sub">248 КБ · 1 янв. 2027, 17:55</span></div>
      </div>
      <div class="cmd-prev__rows" id="qah-cmd-rows">
        <div class="cmd-prev__row">{ui('u-folder')}Документы</div>
        <div class="cmd-prev__row">{ui('u-bookmark')}Лежит в полке со 2 января</div>
        <div class="cmd-prev__row">{ui('u-clock')}Открывали 4 раза за неделю</div>
      </div>
    </aside>
  </div>
  <div class="cmd__foot">
    <span><span class="kbd">↑</span><span class="kbd">↓</span> выбрать</span>
    <span><span class="kbd">↵</span> открыть</span>
    <span><span class="kbd">esc</span> закрыть</span>
    <span class="sp"></span>
    <span id="qah-cmd-status" aria-live="polite">Индекс перестроен 2 минуты назад</span>
  </div>
</section>'''

tile = lambda on, ic, name, sub: (
    f'<button class="tile{" is-on" if on else ""}"><span class="tile__top"><span class="tile__ic">{ui(ic)}</span>'
    f'<span><span class="tile__name">{name}</span><span class="tile__sub">{sub}</span></span></span>'
    f'<span style="display:flex;justify-content:flex-end;width:100%"><span class="tile__switch"></span></span></button>'
)

notifs = [
    ('px-note', '', 'Сообщения', 'сейчас', 'Аня: Привет! Посмотрела новый макет «Тихого шума» — выглядит очень чисто. Обсудим вечером?'),
    ('px-note', 'notif--warm', 'Календарь', 'через 12 мин', 'Созвон с командой дизайна · 19:00–19:30. Ссылка уже в полке.'),
    ('px-file', 'notif--neutral', 'Полка', '18:41', 'Файл «Смета 2027.numbers» закреплён и синхронизирован на всех устройствах.'),
    ('px-gear', 'notif--neutral', 'QAH', '18:30', 'Обновление 0.4.2 установлено: индекс файлов стал быстрее на 35%.'),
]
notif_html = ''.join(
    f'<div class="notif {mod}"><span class="notif__ic">{px(ic)}</span><div class="notif__txt">'
    f'<div class="notif__top"><b>{title}</b><time>{time}</time></div><p>{text}</p></div></div>'
    for ic, mod, title, time, text in notifs
)

curtain = f'''<section class="curtain" role="dialog" aria-label="Шторка" tabindex="-1">
  <div class="curtain__grab"></div>
  <div class="curtain__head">
    <span class="q">{px('px-q')}</span><b>Шторка</b><span>пульт, полка и уведомления в одном листе</span>
    <button type="button" class="curtain__close js-desk" data-tip="Свернуть · Esc">Свернуть <span class="kbd">esc</span>{ui('u-chev-down')}</button>
  </div>
  <div class="curtain__body">
    <div class="ccol">
      <div class="ccol__head"><b>Пульт</b><span>всё под рукой</span></div>
      <div class="tiles">
        {tile(True, 'u-wifi', 'Wi‑Fi', 'Дом · 2 устройства')}
        {tile(True, 'u-bt', 'Bluetooth', 'Наушники и часы')}
        {tile(False, 'u-airdrop', 'AirDrop', 'Только контакты')}
        {tile(False, 'u-focus', 'Фокус', 'до 09:00')}
      </div>
      <div class="sliders">
        <div class="slider">{ui('u-sun')}<span class="slider__label">Яркость</span><div class="range" style="--v:72%"><i style="width:72%"></i></div><span class="slider__val">72%</span></div>
        <div class="slider">{ui('u-volume')}<span class="slider__label">Громкость</span><div class="range" style="--v:44%"><i style="width:44%"></i></div><span class="slider__val">44%</span></div>
      </div>
      <div class="focus-card">
        <div class="focus-card__ic">{ui('u-moon')}</div>
        <div class="focus-card__txt"><b>Тишина</b><span>до 09:00 · уведомления свёрнуты</span></div>
        <span class="tile__switch"></span>
      </div>
    </div>
    <div class="ccol">
      <div class="ccol__head"><b>Полка</b><span>3 файла · обновлена сейчас</span></div>
      <div class="shelf-grid">
        <button class="sf-card sf-card--wide">
          <span class="sf-card__prev">{sheet(7, 3)}</span>
          <span class="sf-card__body"><b>Смета 2027.numbers</b><span>248 КБ · таблица · 1 янв.</span><span class="sf-card__tags"><span class="sf-tag">в работе</span><span class="sf-tag">изменён 17:55</span></span></span>
        </button>
        <button class="sf-card sf-card--sm">
          <span class="sf-thumb sf-thumb--key"></span>
          <span class="sf-name">{px('px-note')}<b>Концепция.key</b></span>
        </button>
        <button class="sf-card sf-card--sm">
          <span class="sf-thumb sf-thumb--img"></span>
          <span class="sf-name">{px('px-brush')}<b>Афиша.png</b></span>
        </button>
      </div>
      <div class="shelf-drop">{ui('u-plus')}Перетащите файл — он появится здесь</div>
      <div class="shelf-now">
        <span class="shelf-now__cover"></span>
        <div class="shelf-now__txt"><b>Тёплый шум</b><span>Kepler · 1:42 из 4:08</span></div>
        <button class="shelf-now__btn" data-toggle="stage" title="Открыть сцену">{ui('u-play')}</button>
      </div>
    </div>
    <div class="ccol">
      <div class="ccol__head"><b>Уведомления</b><button class="link">Очистить</button></div>
      <div class="notifs">{notif_html}</div>
      <button class="notif__all">Показать ещё 6 {ui('u-chev-down')}</button>
    </div>
  </div>
</section>'''

tracks = [
    ('Северный свет', 'Мираж', '3:24', ''),
    ('Стеклянный дождь', 'Orfei', '4:02', ''),
    ('Тёплый шум', 'Kepler', '4:08', 'true'),
    ('После полуночи', 'Nuar', '3:46', ''),
    ('Тихий канал', 'Kepler', '5:12', ''),
]
tr_html = ''
for i, (title, artist, dur, on) in enumerate(tracks):
    tr_html += (
        f'<button type="button" class="st-track{" is-on" if on else ""}" data-track="{i}"'
        + (' aria-current="true"' if on else '')
        + f' aria-label="Включить трек «{title}» — {artist}">'
        f'<span class="st-track__n">{i + 1:02d}</span>'
        f'<span class="st-track__cover"></span><span class="st-track__txt"><b>{title}</b><span>{artist}</span></span>'
        + ('<span class="st-eq"><i></i><i></i><i></i><i></i></span>' if on else f'<span class="st-track__dur">{dur}</span>')
        + '</button>'
    )

stageview = f'''<section class="stageview" aria-label="Сцена" tabindex="-1">
  <div class="st-top">
    <div class="st-brand"><span class="q">{px('px-q')}</span>QAH · Сцена</div>
    <button type="button" class="st-exit js-desk" data-tip="Свернуть · Esc">Свернуть сцену <span class="kbd">esc</span>{ui('u-chev-down')}</button>
  </div>
  <div class="st-clock"><span data-date-long>суббота, 2 января</span><b data-clock>18:44</b></div>
  <aside class="st-queue" aria-label="Очередь воспроизведения">
    <div class="st-label"><i></i>Очередь · вечер</div>
    {tr_html}
  </aside>
  <div class="st-now" aria-live="polite"><b data-now-title>Тёплый шум</b><span data-now-sub>Kepler · альбом «Тихий канал»</span></div>
  <div class="st-transport">
    <div class="st-tp__now"><span class="st-tp__cover"></span><div><b data-tp-title>Тёплый шум</b><span data-tp-artist>Kepler</span></div></div>
    <div class="st-tp__mid">
      <div class="st-tp__btns">
        <button type="button" class="st-tp__btn" data-player="prev" data-tip="Предыдущий · ←" aria-label="Предыдущий трек">{ui('u-prev')}</button>
        <button type="button" class="st-tp__play" id="qah-play" data-player="toggle" data-tip="Пауза · Space" aria-label="Пауза">{ui('u-pause')}</button>
        <button type="button" class="st-tp__btn" data-player="next" data-tip="Следующий · →" aria-label="Следующий трек">{ui('u-next')}</button>
      </div>
      <div class="st-tp__progress">
        <span data-elapsed>1:42</span>
        <input class="st-tp__range" id="qah-progress" type="range" min="0" max="248" step="1" value="102" aria-label="Позиция воспроизведения">
        <span data-duration>4:08</span>
      </div>
    </div>
    <div class="st-tp__right">
      <button type="button" class="st-tp__iconbtn" id="qah-mute" data-tip="Выключить звук · M" aria-label="Выключить звук">{ui('u-volume')}</button>
      <input class="st-tp__vol" id="qah-volume" type="range" min="0" max="100" step="1" value="68" aria-label="Громкость">
      <span class="st-tp__eq" aria-hidden="true">{ui('u-eq')}</span>
      <button type="button" class="st-tp__iconbtn" id="qah-queue-toggle" data-tip="Очередь · Q" aria-label="Скрыть или показать очередь">{ui('u-list')}</button>
    </div>
  </div>
</section>'''

mock_files = f'''<div class="mock mock--files">
  <div class="mock__bar"><span class="mock__q">Q</span><b>Файлы · Документы</b><i></i></div>
  <div class="mock__body">
    <div class="mock__side"><i class="on"></i><i></i><i></i><i></i><i></i><i></i></div>
    <div class="mock__list">
      <div class="mock__row on"><i></i><b></b></div>
      <div class="mock__row"><i></i><b></b></div>
      <div class="mock__row"><i></i><b></b></div>
      <div class="mock__row"><i></i><b></b></div>
      <div class="mock__row"><i></i><b></b></div>
      <div class="mock__row"><i></i><b></b></div>
      <div class="mock__row"><i></i><b></b></div>
    </div>
    <div class="mock__insp"><span class="mcover"></span><i></i><i></i><i></i></div>
  </div>
</div>'''

mock_notes = '''<div class="mock mock--notes">
  <h4>План на неделю</h4>
  <div class="ln"></div><div class="ln" style="width:82%"></div>
  <div class="li"><i class="on"></i><b style="width:80%"></b></div>
  <div class="li"><i class="on"></i><b style="width:64%"></b></div>
  <div class="li"><i></i><b style="width:72%"></b></div>
  <div class="ln" style="width:46%;margin-top:8px"></div>
</div>'''

mock_canvas = '''<div class="mock mock--canvas">
  <div class="poster"><small>Афиша · весна 2027</small><b>Тихий<br>шум</b><span>Kepler · живой звук · 14 марта</span></div>
</div>'''

mock_music = '''<div class="mock mock--music">
  <span class="mcover"></span>
  <div class="mtxt"><small>Сейчас играет</small><b>Тёплый шум</b><span>Kepler · 1:42 / 4:08</span>
    <div class="wave"><i style="height:35%"></i><i style="height:70%"></i><i style="height:100%"></i><i style="height:55%"></i><i style="height:85%"></i><i style="height:40%"></i><i style="height:65%"></i><i style="height:25%"></i><i style="height:75%"></i><i style="height:50%"></i><i style="height:90%"></i><i style="height:35%"></i></div>
  </div>
</div>'''

mock_stage = '''<div class="mock mock--stage"><span>Суббота, 2 января</span><b>18:44</b><div class="bar"><i></i><i></i><i></i></div></div>'''

mock_chat = '''<div class="mock mock--chat">
  <div class="bubble me">Собери сводку по смете и приложи файл</div>
  <div class="bubble ai">В смете 12 строк, итог — 486 000 ₽. Файл в полке.</div>
  <div class="miniattach"><i></i><b></b></div>
  <div class="mininput"><i></i></div>
</div>'''


mock_numbers = f'''<div class="mock mock--numbers">
  <div class="mock__bar"><span class="mock__q">Q</span><b>Числа · Смета 2027</b><i></i></div>
  <div class="mock__sheet">{sheet(5, 2)}</div>
</div>'''


def wincard(kind, icon, title, sub, mock=None, extra='', active=False, flow='work'):
    prev = f'<div class="wincard__prev">{mock}</div>' if mock else ''
    return f'''<button type="button" class="wincard wincard--{kind}{" is-active" if active else ""} {extra}" data-state="desk" data-flow-card="{flow}">
      {prev}
      <div class="wincard__foot">{px(icon)}<b>{title}</b><span>{sub}</span></div>
    </button>'''


spaces = f'''<section class="spaces" aria-label="Потоки" tabindex="-1">
  <div class="spaces__head">
    <div><h2>Потоки</h2><p>Три потока · девять окон · собраны по задачам, а не по приложениям</p></div>
    <div class="spaces__hint">{ui('u-layers')}Потяните вбок или нажмите <span class="kbd">[</span> <span class="kbd">]</span></div>
  </div>
  <div class="spaces__grid">
    <div class="space is-current" data-flow="work" aria-current="true">
      <div class="space__head"><span class="space__num">01</span><span class="space__name">Смета 2027</span><span class="space__count">3 окна</span><button type="button" class="space__open" data-flow-open="work">Открыть {ui('u-arrow-ur')}</button></div>
      <div class="space__body">
        {wincard('lg', 'px-folder', 'Файлы — Смета 2027.numbers', 'сейчас', mock_files, active=True, flow='work')}
        {wincard('sm', 'px-note', 'Заметки — правки к смете', '5 мин', mock_notes, flow='work')}
        {wincard('mini', 'px-gauge', 'Числа — Лист 1', 'итог 486 000 ₽', flow='work')}
        <button type="button" class="space__new" data-new="work">{ui('u-plus')}Новое окно в «Смете 2027»</button>
      </div>
    </div>
    <div class="space" data-flow="quiet">
      <div class="space__head"><span class="space__num">02</span><span class="space__name">Тихий шум</span><span class="space__count">3 окна</span><button type="button" class="space__open" data-flow-open="quiet">Открыть {ui('u-arrow-ur')}</button></div>
      <div class="space__body">
        {wincard('lg', 'px-brush', 'Холст — Афиша «Тихий шум»', '12 мин', mock_canvas, flow='quiet')}
        {wincard('sm', 'px-speaker', 'Музыка — Тёплый шум', 'играет', mock_music, flow='quiet')}
        {wincard('mini', 'px-note', 'Диалог QAH — тексты для афиши', '1 мин', flow='quiet')}
        <button type="button" class="space__new" data-new="quiet">{ui('u-plus')}Новое окно в «Тихом шуме»</button>
      </div>
    </div>
    <div class="space" data-flow="night">
      <div class="space__head"><span class="space__num">03</span><span class="space__name">Ночь</span><span class="space__count">3 окна</span><button type="button" class="space__open" data-flow-open="night">Открыть {ui('u-arrow-ur')}</button></div>
      <div class="space__body">
        {wincard('lg', 'px-speaker', 'Сцена — Тёплый шум', 'сейчас', mock_stage, flow='night')}
        {wincard('sm', 'px-q', 'Диалог QAH — Смета 2027', '1 мин', mock_chat, flow='night')}
        {wincard('mini', 'px-file', 'Файлы — Документы', 'фон', flow='night')}
        <button type="button" class="space__new" data-new="night">{ui('u-plus')}Новое окно в «Ночи»</button>
      </div>
    </div>
  </div>
</section>'''

chat = f'''<section class="chat" role="dialog" aria-label="Диалог QAH" tabindex="-1">
  <span class="chat__neck"></span>
  <header class="chat__head">
    <span class="chat__avatar">{px('px-q')}</span>
    <div class="chat__head-txt"><b>Диалог</b><span><i></i>видит 3 файла · работает локально</span></div>
    <div class="chat__win">
      <button type="button" data-tip="Свернуть" aria-label="Свернуть диалог">{ui('u-minus')}</button>
      <button type="button" class="js-desk" data-tip="Закрыть · Esc" aria-label="Закрыть диалог">{ui('u-x')}</button>
    </div>
  </header>
  <div class="chat__msgs" id="qah-chat-msgs">
    <div class="msg-user">Собери короткую сводку по «Смете 2027» и приложи файл.<div class="msg-meta">18:43</div></div>
    <div class="msg-ai">
      <span class="msg-ai__av">{px('px-q')}</span>
      <div class="msg-ai__body">
        <div class="msg-ai__bubble">В смете 12 строк, итог — <b>486 000 ₽</b>. Сильнее всего выросла статья «Печать»: +18% к декабрю. Файл уже в полке.</div>
        <div class="attach">
          <span class="attach__ic">{px('px-file')}</span>
          <span class="attach__txt"><b>Смета 2027.numbers</b><span>248 КБ · Таблица · Документы</span></span>
          <button type="button" class="attach__btn" data-state="desk">Открыть {ui('u-arrow-ur')}</button>
        </div>
        <div class="chips">
          <button type="button" class="qchip" data-prompt="Пересчитай итог по смете">{ui('u-refresh')}Пересчитать итог</button>
          <button type="button" class="qchip" data-prompt="Отправь смету Ане">{ui('u-share')}Отправить Ане</button>
          <button type="button" class="qchip" data-prompt="Сделай копию сметы">{ui('u-plus')}Сделать копию</button>
        </div>
      </div>
    </div>
    <div class="msg-user">Оставь в полке и напомни в 19:00.<div class="msg-meta">18:44</div></div>
    <div class="msg-ai">
      <span class="msg-ai__av">{px('px-q')}</span>
      <div class="msg-ai__body"><div class="msg-ai__bubble">Готово. Напоминание — сегодня в 19:00, файл закреплён в полке.</div></div>
    </div>
  </div>
  <form class="chat__input" id="qah-chat-form">
    <input class="chat__input-field" id="qah-chat-input" type="text" placeholder="Спросить QAH…" autocomplete="off" aria-label="Сообщение QAH">
    <button type="button" class="ibtn" data-chat-action="attach" data-tip="Прикрепить файл" aria-label="Прикрепить файл">{ui('u-paperclip')}</button>
    <button type="button" class="ibtn" data-chat-action="voice" data-tip="Голосовой ввод" aria-label="Голосовой ввод">{ui('u-mic')}</button>
    <button type="submit" class="chat__send" data-tip="Отправить · Enter" aria-label="Отправить сообщение">{ui('u-send')}</button>
  </form>
  <div class="chat__foot"><b>QAH 0.4</b> · отвечает на этом устройстве · ↵ отправить</div>
</section>'''

nav = '''<button type="button" class="demo-help" id="qah-demo-help" aria-label="Сценарии прототипа" aria-expanded="false" aria-controls="qah-demo-nav" data-tip="Сценарии прототипа · ?">?</button>
<nav class="demo-nav" id="qah-demo-nav" aria-label="Сценарии" aria-hidden="true" inert>
  <div class="demo-nav__cap">Сценарии · 1–7</div>
  <button type="button" data-state="desk" class="on"><i>01</i>Стол</button>
  <button type="button" data-state="menu"><i>02</i>Капля</button>
  <button type="button" data-state="cmd"><i>03</i>Команды</button>
  <button type="button" data-state="curtain"><i>04</i>Шторка</button>
  <button type="button" data-state="stage"><i>05</i>Сцена</button>
  <button type="button" data-state="spaces"><i>06</i>Потоки</button>
  <button type="button" data-state="chat"><i>07</i>Диалог</button>
  <div class="demo-nav__hint">Кликайте по ленте, «⋯», часам и искре. Esc закрывает верхний слой, ? скрывает панель.<br>Пробел — пауза, ← → — перемотка в сцене, [ ] — потоки.</div>
</nav>
<div class="toast" id="qah-toast" role="status" aria-live="polite"></div>'''

html = f'''<!doctype html>
<html lang="ru">
<head>
<meta charset="utf-8">
<title>QAH · Поток — живой рабочий стол</title>
<meta name="viewport" content="width=device-width, initial-scale=1">
<link rel="stylesheet" href="css/qah.css">
</head>
<body class="state-desk">
<div id="sprite" style="position:absolute;width:0;height:0;overflow:hidden">{ICONS}</div>
<div id="viewport"><div id="stage" class="stage">
  <div class="wall"></div>
  {cap}
  {app}
  {peek}
  {ribbon}
  <div class="scrim js-desk"></div>
  {cmd}
  {curtain}
  {spaces}
  {chat}
  {stageview}
</div></div>
{nav}
<script src="js/qah.js"></script>
</body>
</html>
'''
open(os.path.join(ROOT, 'qah.html'), 'w', encoding='utf-8').write(html)
print('qah.html written:', len(html), 'chars')
