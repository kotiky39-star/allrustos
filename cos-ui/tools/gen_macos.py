#!/usr/bin/env python3
# Генератор страницы «macOS × QAH» для QAH/COS.
# Пишет cos-ui/macos.html: 7 экранов 1920×1080 + спецификация.
import os, re, sys
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ICONS = open(os.path.join(ROOT, 'macos-assets', 'icons.svg'), encoding='utf-8').read()

def qah_logo():
    return ('<span class="mb-qah"><svg viewBox="0 0 18 18" fill="none" stroke="currentColor" stroke-linecap="round" stroke-linejoin="round">'
            '<circle cx="8.1" cy="8.7" r="5.2" stroke-width="2"/>'
            '<path d="M10.9 11.5 L15.3 15.9" stroke-width="2.2"/>'
            '<path class="ray" d="M15 1.6 L15.5 2.8 L16.7 3.3 L15.5 3.8 L15 5 L14.5 3.8 L13.3 3.3 L14.5 2.8 Z" stroke="none"/>'
            '</svg></span>')

GLYPHS = {
 'wifi': '<path d="M2.6 8.7 C5.4 6.1 8.6 4.8 12 4.8 C15.4 4.8 18.6 6.1 21.4 8.7"/><path d="M5.7 12 C7.5 10.3 9.6 9.4 12 9.4 C14.4 9.4 16.5 10.3 18.3 12"/><path d="M8.9 15.3 C9.8 14.4 10.8 14 12 14 C13.2 14 14.2 14.4 15.1 15.3"/><circle cx="12" cy="18.4" r="1.25" fill="currentColor" stroke="none"/>',
 'battery': '<rect x="2" y="7" width="18.4" height="10" rx="3" fill="none" stroke="currentColor" stroke-width="1.15" opacity=".55"/><rect x="4.1" y="9.1" width="14.2" height="5.8" rx="1.4" fill="currentColor" stroke="none"/><path d="M21.6 10.4 V13.6" stroke="currentColor" stroke-width="1.7" opacity=".55"/>',
 'search': '<circle cx="11" cy="11" r="6.6"/><path d="M16 16 L20.6 20.6"/>',
 'cc': '<rect x="3" y="5.4" width="18" height="6" rx="3"/><circle cx="16.4" cy="8.4" r="2.1" fill="currentColor" stroke="none"/><rect x="3" y="12.6" width="18" height="6" rx="3"/><circle cx="7.6" cy="15.6" r="2.1" fill="currentColor" stroke="none"/>',
 'sidebar': '<rect x="3" y="5" width="18" height="14" rx="3"/><path d="M9.2 5 V19"/><rect x="4.7" y="6.7" width="3.1" height="10.6" rx="1" fill="currentColor" stroke="none" opacity=".28"/>',
 'back': '<path d="M14.5 5.5 L8 12 L14.5 18.5" stroke-width="2.1"/>',
 'forward': '<path d="M9.5 5.5 L16 12 L9.5 18.5" stroke-width="2.1"/>',
 'chev-down': '<path d="M6 9 L12 15 L18 9" stroke-width="2.3"/>',
 'chev-right': '<path d="M9 5.5 L15.5 12 L9 18.5" stroke-width="2.3"/>',
 'grid': '<rect x="3.5" y="3.5" width="7" height="7" rx="1.8" fill="currentColor" stroke="none"/><rect x="13.5" y="3.5" width="7" height="7" rx="1.8" fill="currentColor" stroke="none"/><rect x="3.5" y="13.5" width="7" height="7" rx="1.8" fill="currentColor" stroke="none"/><rect x="13.5" y="13.5" width="7" height="7" rx="1.8" fill="currentColor" stroke="none"/>',
 'list': '<g fill="none" stroke="currentColor" stroke-width="1.7"><path d="M8.6 6.4 H20"/><path d="M8.6 12 H20"/><path d="M8.6 17.6 H20"/></g><g fill="currentColor" stroke="none"><circle cx="4.4" cy="6.4" r="1.25"/><circle cx="4.4" cy="12" r="1.25"/><circle cx="4.4" cy="17.6" r="1.25"/></g>',
 'columns': '<rect x="3" y="5" width="18" height="14" rx="2.5"/><path d="M9 5 V19"/><path d="M15 5 V19"/>',
 'gallery': '<rect x="3" y="5" width="18" height="14" rx="2.5"/><rect x="3.9" y="5.9" width="16.2" height="9.2" rx="1.7" fill="currentColor" stroke="none" opacity=".24"/><path d="M3 16.2 H21"/>',
 'sort': '<path d="M7 5.2 V18.8 M7 18.8 L3.9 15.5 M7 18.8 L10.1 15.5"/><path d="M17 18.8 V5.2 M17 5.2 L13.9 8.5 M17 5.2 L20.1 8.5"/>',
 'share': '<path d="M12 3.4 V14.2"/><path d="M8.2 7.2 L12 3.3 L15.8 7.2"/><path d="M7.2 10.6 H5.5 C4.4 10.6 3.5 11.5 3.5 12.6 V18.6 C3.5 19.7 4.4 20.6 5.5 20.6 H18.5 C19.6 20.6 20.5 19.7 20.5 18.6 V12.6 C20.5 11.5 19.6 10.6 18.5 10.6 H16.8"/>',
 'tag': '<path d="M11.2 3.5 H19.5 V11.8 L11.5 19.8 C10.7 20.6 9.4 20.6 8.6 19.8 L4.2 15.4 C3.4 14.6 3.4 13.3 4.2 12.5 Z"/><circle cx="15.5" cy="8.5" r="1.5" fill="currentColor" stroke="none"/>',
 'more': '<circle cx="12" cy="12" r="8.8"/><g fill="currentColor" stroke="none"><circle cx="8.1" cy="12" r="1.2"/><circle cx="12" cy="12" r="1.2"/><circle cx="15.9" cy="12" r="1.2"/></g>',
 'clock': '<circle cx="12" cy="12" r="8.5"/><path d="M12 7.2 V12 L15.4 14.1"/>',
 'apps': '<rect x="3.6" y="3.6" width="7.1" height="7.1" rx="2" fill="currentColor" stroke="none"/><rect x="13.3" y="3.6" width="7.1" height="7.1" rx="2" fill="currentColor" stroke="none"/><rect x="3.6" y="13.3" width="7.1" height="7.1" rx="2" fill="currentColor" stroke="none"/><rect x="13.3" y="13.3" width="7.1" height="7.1" rx="2" fill="currentColor" stroke="none"/>',
 'desktop': '<rect x="3" y="4.5" width="18" height="12.4" rx="2.5"/><path d="M12 17 V20 M8.8 20 H15.2"/>',
 'doc': '<path d="M6.5 3.6 H13.8 L18.4 8.2 V19 C18.4 20 17.6 20.8 16.6 20.8 H6.5 C5.5 20.8 4.7 20 4.7 19 V5.4 C4.7 4.4 5.5 3.6 6.5 3.6 Z"/><path d="M13.8 3.6 V8.2 H18.4"/>',
 'download': '<circle cx="12" cy="12" r="8.8"/><path d="M12 7.4 V15.4 M8.8 12.4 L12 15.7 L15.2 12.4"/>',
 'music': '<path d="M9.2 17.4 V6.3 L18 4.2 V15.3"/><ellipse cx="6.8" cy="17.5" rx="2.5" ry="2" fill="currentColor" stroke="none"/><ellipse cx="15.6" cy="15.4" rx="2.5" ry="2" fill="currentColor" stroke="none"/>',
 'photos': '<rect x="3.5" y="5" width="17" height="14" rx="2.6"/><circle cx="8.4" cy="10" r="1.5" fill="currentColor" stroke="none"/><path d="M4.5 17.2 L9.5 12.1 L13 15.5 L15.5 13 L19.5 16.9"/>',
 'cloud': '<path d="M7.2 18.5 H17.2 C19.2 18.5 20.8 16.9 20.8 14.9 C20.8 13 19.3 11.5 17.4 11.4 C17 8.4 14.4 6.2 11.3 6.2 C8.5 6.2 6.2 8.1 5.7 10.7 C3.9 11 2.5 12.5 2.5 14.4 C2.5 16.6 4.4 18.5 7.2 18.5 Z"/>',
 'house': '<path d="M3.5 11 L12 3.8 L20.5 11"/><path d="M5.8 9.6 V19.5 H18.2 V9.6"/><path d="M10 19.5 V14 H14 V19.5"/>',
 'bluetooth': '<path d="M7 7.6 L16.6 16.8 L12 20.8 V3.2 L16.6 7.2 L7 16.4"/>',
 'airdrop': '<circle cx="12" cy="18" r="1.75" fill="currentColor" stroke="none"/><path d="M7.4 15.8 C8 14 9.7 12.9 12 12.9 C14.3 12.9 16 14 16.6 15.8"/><path d="M4.4 13.4 C5.6 10 8.5 7.9 12 7.9 C15.5 7.9 18.4 10 19.6 13.4"/><path d="M1.8 10.6 C3.8 6 7.5 3.6 12 3.6 C16.5 3.6 20.2 6 22.2 10.6"/>',
 'link': '<g transform="rotate(-45 12 12)"><rect x="2.2" y="8.4" width="10.6" height="7.2" rx="3.6"/><rect x="11.2" y="8.4" width="10.6" height="7.2" rx="3.6"/></g>',
 'sun': '<circle cx="12" cy="12" r="3.4" fill="currentColor" stroke="none"/><path d="M12 3.2 V5.4 M12 18.6 V20.8 M3.2 12 H5.4 M18.6 12 H20.8 M5.8 5.8 L7.3 7.3 M16.7 16.7 L18.2 18.2 M18.2 5.8 L16.7 7.3 M7.3 16.7 L5.8 18.2" stroke-width="1.8"/>',
 'volume': '<path d="M3.6 9.6 H7.8 L12.7 5.6 V18.4 L7.8 14.4 H3.6 Z" fill="currentColor" stroke="none"/><path d="M15.8 9 C17.1 10.3 17.1 13.7 15.8 15"/><path d="M18.3 6.7 C21.1 9.4 21.1 14.6 18.3 17.3"/>',
 'moon': '<path d="M19.6 14.3 A8.5 8.5 0 1 1 9.7 4.4 A7 7 0 0 0 19.6 14.3 Z" fill="currentColor" stroke="none"/>',
 'stage': '<g fill="none" stroke="currentColor"><rect x="8.2" y="4.8" width="12.8" height="10" rx="2.2"/><rect x="10.6" y="9.2" width="10.4" height="9.2" rx="2.2" fill="rgba(255,255,255,.02)"/></g><g fill="currentColor" stroke="none"><circle cx="4.2" cy="7.2" r="1.05"/><circle cx="4.2" cy="11.5" r="1.05"/><circle cx="4.2" cy="15.8" r="1.05"/></g>',
 'mirror': '<rect x="3" y="5" width="13" height="10" rx="2.2"/><rect x="8" y="9" width="13" height="10" rx="2.2" fill="currentColor" stroke="currentColor" opacity=".22"/>',
 'airplay': '<path d="M6.2 14 H4.6 C3.5 14 2.6 13.1 2.6 12 V6 C2.6 4.9 3.5 4 4.6 4 H19.4 C20.5 4 21.4 4.9 21.4 6 V12 C21.4 13.1 20.5 14 19.4 14 H17.8"/><path d="M12 12.4 L17.3 20.2 H6.7 Z"/>',
 'play': '<path d="M8.2 5.6 L19 12 L8.2 18.4 Z" fill="currentColor" stroke="none"/>',
 'backward': '<path d="M11.4 6.4 V17.6 L4 12 Z M20 6.4 V17.6 L12.6 12 Z" fill="currentColor" stroke="none"/>',
 'forward': '<path d="M12.6 6.4 V17.6 L20 12 Z M4 6.4 V17.6 L11.4 12 Z" fill="currentColor" stroke="none"/>',
 'arrow-right': '<path d="M5 12 H19 M13.4 6.4 L19 12 L13.4 17.6" stroke-width="2.2"/>',
 'lock': '<rect x="5" y="10.5" width="14" height="10" rx="2.8"/><path d="M8.2 10.5 V7.8 C8.2 5.6 9.9 4 12 4 C14.1 4 15.8 5.6 15.8 7.8 V10.5"/>',
 'chev-up': '<path d="M6 15 L12 9 L18 15" stroke-width="2.3"/>',
 'win-min': '<path d="M5.5 12 H18.5" stroke-width="1.8"/>',
 'win-max': '<rect x="6.2" y="6.2" width="11.6" height="11.6" rx="1.8" stroke-width="1.8"/>',
 'win-close': '<path d="M6.6 6.6 L17.4 17.4 M17.4 6.6 L6.6 17.4" stroke-width="1.8"/>',
}

def ui(name, cls='', stroke_width=None):
    sw = f' stroke-width="{stroke_width}"' if stroke_width else ''
    return f'<svg class="ui {cls}" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-linecap="round" stroke-linejoin="round"{sw}>{GLYPHS[name]}</svg>'

def ic(name, cls=''):
    return f'<svg class="ic {cls}"><use href="#{name}"/></svg>'

def screen_open(theme='light', extra=''):
    return f'<div class="screen screen--{theme} {extra}">'

def menubar(active=None, date_text='пт, 1 янв. 18:44'):
    left = qah_logo() + '<span class="mb-app">Finder</span>'
    for it in ['Файл', 'Правка', 'Вид', 'Переход', 'Окно', 'Справка']:
        left += f'<span class="mb-item">{it}</span>'
    def pill(inner, key):
        cls = 'mb-pill on' if active == key else 'mb-pill'
        return f'<span class="{cls}">{inner}</span>'
    battery = '<span class="mb-batt">87%<svg viewBox="0 0 24 24" style="width:27px;height:15px" fill="none" stroke="currentColor" stroke-linecap="round">' + GLYPHS['battery'] + '</svg></span>'
    right = battery
    right += pill(ui('wifi'), 'wifi')
    right += pill(ui('search'), 'search')
    right += pill(ui('cc'), 'cc')
    right += '<span class="siri"></span>'
    # дата: если active == date — оборачиваем в плашку
    if active == 'date':
        right += f'<span class="mb-pill on"><span class="mb-date">{date_text}</span></span>'
    else:
        right += f'<span class="mb-date">{date_text}</span>'
    return f'<div class="menubar"><div class="mb-left">{left}</div><div class="mb-right">{right}</div></div>'

DOCK_APPS = [
 ('i-finder', 'Finder', True), ('i-launchpad', 'Launchpad', False), ('i-safari', 'Safari', True),
 ('i-messages', 'Сообщения', True), ('i-mail', 'Почта', False), ('i-maps', 'Карты', False),
 ('i-photos', 'Фото', False), ('i-facetime', 'FaceTime', False), ('i-calendar', 'Календарь', False),
 ('i-contacts', 'Контакты', False), ('i-reminders', 'Напоминания', False), ('i-notes', 'Заметки', True),
 ('i-tv', 'TV', False), ('i-music', 'Музыка', False), ('i-podcasts', 'Подкасты', False),
 ('i-appstore', 'App Store', False), ('i-settings', 'Системные настройки', False),
]

def dock():
    items = ''
    for sym, name, run in DOCK_APPS:
        dot = '<i class="dock-run"></i>' if run else ''
        items += f'<div class="dock-item" title="{name}">{ic(sym)}{dot}</div>'
    items += '<div class="dock-sep"></div>'
    items += f'<div class="dock-item" title="Загрузки">{ic("i-downloads")}</div>'
    items += f'<div class="dock-item" title="Корзина">{ic("i-trash")}</div>'
    return f'<div class="dock">{items}</div>'

def desk_icons():
    return f'''<div class="desk-icons">
      <div class="desk-icon">{ic("i-disk")}<span class="label">Macintosh HD</span></div>
      <div class="desk-icon">{ic("i-folder")}<span class="label">Проекты</span></div>
    </div>'''

SB_FAV = [('clock', 'Недавние'), ('apps', 'Программы'), ('desktop', 'Рабочий стол'), ('doc', 'Документы'), ('download', 'Загрузки'), ('music', 'Музыка'), ('photos', 'Изображения')]
SB_ICLOUD = [('cloud', 'iCloud Drive'), ('share', 'Общий доступ')]
SB_TAGS = [('#FF5F57', 'Красный'), ('#FF9F0A', 'Оранжевый'), ('#FFD60A', 'Жёлтый'), ('#34C759', 'Зелёный'), ('#0A84FF', 'Синий'), ('#AF52DE', 'Фиолетовый')]

LIST_ROWS = [
 ('i-folder', 'Проекты', '1 янв. 2027 г., 18:07', '—', 'Папка'),
 ('i-folder', 'Дизайн', '28 дек. 2026 г., 14:32', '—', 'Папка'),
 ('i-folder', 'Презентации', '22 дек. 2026 г., 11:05', '—', 'Папка'),
 ('i-folder', 'Договоры', '15 дек. 2026 г., 09:48', '—', 'Папка'),
 ('i-folder', 'Исходники', '11 дек. 2026 г., 19:20', '—', 'Папка'),
 ('i-folder', 'Фото', '9 дек. 2026 г., 16:02', '—', 'Папка'),
 ('i-file-num', 'Смета 2027.numbers', '1 янв. 2027 г., 17:55', '248 КБ', 'Таблица Numbers'),
 ('i-file-key', 'Концепция интерфейса.key', '30 дек. 2026 г., 20:15', '14,2 МБ', 'Презентация Keynote'),
 ('i-file-pdf', 'Техзадание.pdf', '29 дек. 2026 г., 16:40', '1,8 МБ', 'Документ PDF'),
 ('i-file-txt', 'Заметки.txt', '27 дек. 2026 г., 12:20', '4 КБ', 'Текст'),
 ('i-file-img', 'Скриншот 2027-01-01.png', '1 янв. 2027 г., 17:42', '2,1 МБ', 'Изображение PNG'),
 ('i-file-zip', 'Архив.zip', '20 дек. 2026 г., 10:08', '48,7 МБ', 'Архив ZIP'),
 ('i-file-txt', 'README.md', '18 дек. 2026 г., 08:30', '6 КБ', 'Текст MD'),
]

ICONVIEW_ITEMS = [
 ('i-folder', 'Проекты', True), ('i-folder', 'Дизайн', False), ('i-folder', 'Презентации', False),
 ('i-folder', 'Договоры', False), ('i-folder', 'Исходники', False), ('i-folder', 'Фото', False),
 ('i-folder', 'Видео', False), ('i-file-num', 'Смета 2027.numbers', False), ('i-file-key', 'Концепция интерфейса.key', False),
 ('i-file-pdf', 'Техзадание.pdf', False), ('i-file-txt', 'Заметки.txt', False), ('i-file-img', 'Скриншот 2027-01-01.png', False),
 ('i-file-zip', 'Архив.zip', False), ('i-file-txt', 'README.md', False), ('i-file-pdf', 'Отчёт за декабрь.pdf', False),
]

def finder(theme='light', view='list', x=292, y=122, w=1336, h=712, title='Документы'):
    side = ''
    dark = ' dark' if theme == 'dark' else ''
    side += '<div class="sb-section"><div class="sb-head">Избранное</div>'
    for gname, label in SB_FAV:
        sel = ' sel' if label == 'Документы' else ''
        side += f'<div class="sb-row{sel}">{ui(gname)}<span>{label}</span></div>'
    side += '</div><div class="sb-section"><div class="sb-head">iCloud</div>'
    for gname, label in SB_ICLOUD:
        side += f'<div class="sb-row">{ui(gname)}<span>{label}</span></div>'
    side += '</div><div class="sb-section"><div class="sb-head">Теги</div>'
    for col, label in SB_TAGS:
        side += f'<div class="sb-row"><i class="tag-dot" style="background:{col}"></i><span>{label}</span></div>'
    side += '</div>'

    seg_on = 'grid' if view == 'icons' else 'list'
    seg = ''
    for gname in ['grid', 'list', 'columns', 'gallery']:
        seg += f'<span class="seg-btn{" on" if gname == seg_on else ""}">{ui(gname)}</span>'
    toolbar = f'''<div class="toolbar">
      <span class="tb-btn tb-side">{ui('sidebar')}</span>
      <span class="tb-btn dim">{ui('back')}</span>
      <span class="tb-btn dim">{ui('forward')}</span>
      <span class="tb-title">{title}{ui('chev-down')}</span>
      <div class="tb-right">
        <div class="seg">{seg}</div>
        <span class="tb-gap"></span>
        <span class="tb-btn">{ui('sort')}</span>
        <span class="tb-btn">{ui('share')}</span>
        <span class="tb-btn">{ui('tag')}</span>
        <span class="tb-btn">{ui('more')}</span>
      </div>
      <span class="tb-sep"></span>
      <div class="wc">
        <span class="wc-btn" title="Свернуть">{ui('win-min')}</span>
        <span class="wc-btn" title="Развернуть">{ui('win-max')}</span>
        <span class="wc-btn wc-close" title="Закрыть">{ui('win-close')}</span>
      </div>
    </div>'''

    if view == 'list':
        content = '<div class="list-view"><div class="thead"><div>Имя</div><div>Дата изменения</div><div>Размер</div><div>Тип</div></div>'
        for i, (sym, name, date, size, kind) in enumerate(LIST_ROWS):
            sel = ' sel' if i == 6 else ''
            content += f'<div class="trow{sel}"><div class="c-name">{ic(sym, "fi")}<span>{name}</span></div><div class="c-date">{date}</div><div class="c-size">{size}</div><div class="c-kind">{kind}</div></div>'
        content += '<div class="list-space"></div></div>'
        count = '13 объектов, 382,4 ГБ свободно'
    else:
        content = '<div class="icon-view">'
        for sym, name, sel in ICONVIEW_ITEMS:
            doc = ' ic--doc' if 'file' in sym else ''
            content += f'<div class="ig-item{" sel" if sel else ""}">{ic(sym, doc)}<span>{name}</span></div>'
        content += '</div>'
        count = '15 объектов, 382,4 ГБ свободно'

    pathbar = f'''<div class="pathbar">
      <span class="crumb"><svg class="ic" style="width:15px;height:15px"><use href="#i-disk"/></svg>Macintosh HD</span>
      {ui('chev-right', 'sep')}
      <span class="crumb">{ui('house')}Пользователь</span>
      {ui('chev-right', 'sep')}
      <span class="crumb">{ic('i-folder')}Документы</span>
      <span class="path-count">{count}</span>
    </div>'''

    return f'''<div class="window window--finder{dark} is-front" style="left:{x}px; top:{y}px; width:{w}px; height:{h}px;">
      <div class="finder__side">{side}</div>
      <div class="finder__main">{toolbar}{content}{pathbar}</div>
    </div>'''

def spotlight():
    rows = ''
    rows += '<div class="sp-sec">Лучшее соответствие</div>'
    rows += f'<div class="sp-row hit">{ic("i-notes")}<div class="sp-txt"><span class="sp-t">Заметки</span><span class="sp-s">Программа</span></div>{ui("chev-right", "sp-arrow")}</div>'
    rows += '<div class="sp-sec">Недавние заметки</div>'
    for n in ['Идеи для интерфейса', 'Список покупок', 'План на неделю']:
        rows += f'<div class="sp-row">{ic("i-notes")}<div class="sp-txt"><span class="sp-t">{n}</span><span class="sp-s">Заметка · 1 января 2027 г.</span></div></div>'
    rows += '<div class="sp-sec">Папки</div>'
    rows += f'<div class="sp-row">{ic("i-folder")}<div class="sp-txt"><span class="sp-t">Заметки</span></div></div>'
    return f'''<div class="spotlight">
      <div class="sp-head">{ui('search')}<span class="sp-query">Заметки</span><span class="sp-caret"></span></div>
      <div class="sp-body">
        <div class="sp-results">{rows}</div>
        <div class="sp-preview">
          {ic("i-notes", "big")}
          <div class="sp-p-name">Заметки</div>
          <div class="sp-p-kind">Программа</div>
          <div class="sp-p-desc">Записывайте мысли, списки и идеи. Заметки синхронизируются через iCloud.</div>
          <div class="sp-p-meta">
            <div><span>Версия</span><b>4.11</b></div>
            <div><span>Размер</span><b>12,4 МБ</b></div>
            <div><span>Изменено</span><b>1 янв. 2027 г.</b></div>
            <div><span>Разработчик</span><b>Apple</b></div>
          </div>
        </div>
      </div>
    </div>'''

def control_center():
    def orb(kind, name, gname):
        return f'<span class="orb orb--{kind}">{ui(gname)}</span>'
    conn = orb('aurora', 'wifi', 'wifi') + orb('aurora', 'bt', 'bluetooth') + orb('aurora', 'airdrop', 'airdrop') + orb('green', 'link', 'link')
    now = f'''<div class="cc-tile cc-now">
      <div class="cover"></div>
      <span class="cc-airplay">{ui('airplay')}</span>
      <div class="now-title">Не воспроизводится</div>
      <div class="now-sub">Музыка</div>
      <div class="now-ctrl"><span class="nf">{ui('backward')}</span><span class="play"><svg class="ui" viewBox="0 0 24 24"><path d="M8.2 5.6 L19 12 L8.2 18.4 Z" fill="currentColor"/></svg></span><span class="nf">{ui('forward')}</span></div>
    </div>'''
    def slider(gname, pct):
        return f'''<div class="cc-slider"><div class="cc-fill" style="width:{pct}%">{ui(gname)}</div><div class="cc-knob" style="left:{pct}%"></div></div>'''
    small = f'''<div class="cc-small">{ui('moon')}<span>Фокус</span></div>
      <div class="cc-small">{ui('stage')}<span>Stage Manager</span></div>
      <div class="cc-small">{ui('mirror')}<span>Повтор экрана</span></div>'''
    return f'''<div class="cc">
      <div class="cc-row"><div class="cc-tile cc-conn">{conn}</div>{now}</div>
      {slider('sun', 64)}
      {slider('volume', 72)}
      <div class="cc-row3">{small}</div>
    </div>'''

LAUNCHPAD_APPS = [
 ('i-finder', 'Finder'), ('i-safari', 'Safari'), ('i-messages', 'Сообщения'), ('i-mail', 'Почта'), ('i-maps', 'Карты'), ('i-photos', 'Фото'), ('i-facetime', 'FaceTime'),
 ('i-calendar', 'Календарь'), ('i-contacts', 'Контакты'), ('i-reminders', 'Напоминания'), ('i-notes', 'Заметки'), ('i-music', 'Музыка'), ('i-podcasts', 'Подкасты'), ('i-tv', 'TV'),
 ('i-appstore', 'App Store'), ('i-settings', 'Системные настройки'), ('i-terminal', 'Терминал'), ('i-books', 'Книги'), ('i-weather', 'Погода'), ('i-clock', 'Часы'), ('i-calc', 'Калькулятор'),
 ('i-preview', 'Просмотр'), ('i-freeform', 'Freeform'), ('i-keynote', 'Keynote'), ('i-pages', 'Pages'), ('i-numbers', 'Numbers'), ('i-shortcuts', 'Команды'), ('i-home', 'Дом'),
]

def launchpad():
    grid = ''
    for sym, name in LAUNCHPAD_APPS:
        grid += f'<div class="lp-item">{ic(sym)}<span>{name}</span></div>'
    return f'''<div class="lp-bg"></div><div class="lp-dim"></div>
    <div class="lp-search">{ui('search')}<span>Поиск</span></div>
    <div class="lp-grid">{grid}</div>
    <div class="lp-dots"><span class="lp-dot on"></span><span class="lp-dot"></span></div>'''

def calendar_widget():
    dows = ['Пн', 'Вт', 'Ср', 'Чт', 'Пт', 'Сб', 'Вс']
    days = [28, 29, 30, 31, 1, 2, 3] + list(range(4, 11)) + list(range(11, 18)) + list(range(18, 25)) + list(range(25, 32))
    cells = ''.join(f'<div class="cal-dow">{d}</div>' for d in dows)
    for i, d in enumerate(days):
        cls = 'cal-day'
        if i < 4: cls += ' other'
        if i % 7 in (5, 6): cls += ' we'
        if d == 1 and i >= 4: cls += ' today'
        if i >= 4 and d == 1 and i < 7:
            cells += f'<div class="{cls}"><span>{d}</span></div>'
        else:
            cells += f'<div class="{cls}">{d}</div>'
    return f'''<div class="widget widget--cal">
      <div class="cal-top"><span class="cal-mon">ЯНВАРЬ</span><span class="cal-year">2027</span></div>
      <div class="cal-grid">{cells}</div>
    </div>'''

def battery_widget():
    def ring(pct):
        C = 97.4
        off = C * (1 - pct / 100)
        return f'''<div class="batt-ring"><svg viewBox="0 0 40 40"><circle class="bg" cx="20" cy="20" r="15.5"/><circle class="fg" cx="20" cy="20" r="15.5" stroke-dasharray="{C}" stroke-dashoffset="{off:.2f}"/></svg>{pct}%</div>'''
    def cell(pct, label):
        return f'<div class="batt-cell">{ring(pct)}<span>{label}</span></div>'
    return f'''<div class="widget widget--batt">
      <div class="batt-head">Аккумулятор</div>
      <div class="batt-row">{cell(87, 'MacBook Air')}{cell(64, 'iPhone')}{cell(72, 'AirPods')}</div>
    </div>'''

def notif(sym, app, time, text):
    return f'''<div class="notif">{ic(sym)}<div class="notif-body"><div class="notif-top"><span class="notif-app">{app}</span><span class="notif-time">{time}</span></div><div class="notif-text">{text}</div></div></div>'''

def notification_center():
    weather = '''<div class="widget widget--weather">
      <div class="ww-city">Хельсинки<span>Сейчас</span></div>
      <div class="ww-temp">−3°</div>
      <div class="ww-cond">Небольшой снег</div>
      <svg class="ww-glyph" viewBox="0 0 64 64" fill="none">
        <circle cx="43" cy="19" r="9" fill="#FFD43B"/>
        <path d="M19 41 C11.8 41 7.4 36.2 8.2 30.8 C9 25.4 13.7 22 19.4 22.4 C21.8 14.2 29 9.6 37 10.8 C45 12 50 18.4 49.2 25.2 C55.4 24.8 60.2 29.2 60 35 C59.8 38.8 56.8 41 52 41 Z" fill="rgba(255,255,255,.96)"/>
        <g stroke="#fff" stroke-width="2.4" stroke-linecap="round"><path d="M22 48 L20 53"/><path d="M32 48 L30 53"/><path d="M42 48 L40 53"/></g>
      </svg>
      <div class="ww-foot"><span>Макс. −1°</span><span>Мин. −6°</span></div>
    </div>'''
    cards = ''
    cards += notif('i-messages', 'Сообщения', 'сейчас', '<b>Аня:</b> Привет! Посмотрела новый макет — выглядит очень чисто. Обсудим вечером?')
    cards += notif('i-mail', 'Почта', '17:12', '<b>Dribbble:</b> Еженедельная подборка — 12 работ, которые стоит увидеть.')
    cards += notif('i-calendar', 'Календарь', 'через 15 мин', '<b>Созвон с командой дизайна</b> · 19:00—19:30')
    cards += notif('i-reminders', 'Напоминания', '16:30', '<b>Позвонить в сервис</b> — узнать про доставку.')
    cards += notif('i-appstore', 'App Store', 'вчера', 'Доступны обновления: Keynote, Pages, Numbers.')
    return f'''<div class="nc">
      <div class="nc-head"><div><div class="nc-weekday">ПЯТНИЦА</div><div class="nc-date">1 января</div></div><div class="nc-time">18:44</div></div>
      <div class="nc-widgets">{weather}{calendar_widget()}{battery_widget()}</div>
      <div class="nc-label"><b>Уведомления</b><span>Очистить</span></div>
      <div class="notifs">{cards}</div>
    </div>'''

def lock_screen():
    return '''<div class="wall wall--light wall--lock"></div>
    <div class="lock-vignette"></div>
    <div class="lock">
      <div class="lock-date">Пятница, 1 января</div>
      <div class="lock-time">18:44</div>
      <div class="lock-login">
        <div class="avatar"><svg viewBox="0 0 100 100"><circle cx="50" cy="38" r="18" fill="#F7E4D3"/><path d="M12 104 C14 78 29 62 50 62 C71 62 86 78 88 104 Z" fill="#F2DBC8" opacity=".96"/></svg></div>
        <div class="lock-name">Пользователь</div>
        <div class="lock-field"><span>Введите пароль</span><span class="lock-go">''' + ui('arrow-right') + '''</span></div>
        <div class="lock-hint">Touch ID или введите пароль</div>
      </div>
    </div>'''

# ───────────── Экраны ─────────────
screens = []

# 01 Рабочий стол
screens.append(('Рабочий стол', 'Светлая тема, Finder в виде списка, Dock с системными приложениями и две иконки на столе. Кнопки окна — как в Windows 11, в меню-баре знак Q с лучом, на кромке окна — луч фокуса.',
    screen_open('light') + '<div class="wall wall--light"></div>' + desk_icons() + finder('light', 'list') + menubar() + dock() + '</div>'))

# 02 Тёмная тема
screens.append(('Тёмная тема', 'Тот же Finder в тёмном оформлении и в иконном виде: папки и документы крупнее, подписи белые, выбранная подпись — на бирюзовой плашке, в Dock — пилюли запуска.',
    screen_open('dark') + '<div class="wall wall--dark"></div>' + desk_icons() + finder('dark', 'icons') + menubar() + dock() + '</div>'))

# 03 Spotlight
screens.append(('Spotlight', 'Поиск по системе по центру экрана: запрос «Заметки», лучшее соответствие на аврора-градиенте, недавние заметки и папка слева, крупная иконка и сведения справа.',
    screen_open('light') + '<div class="wall wall--light wall--dim"></div>' + desk_icons() + finder('light', 'list') + '<div class="sp-shade"></div>' + spotlight() + menubar(active='search') + dock() + '</div>'))

# 04 Пункт управления
screens.append(('Пункт управления', 'Панель под меню-баром: бирюзовые кнопки Wi‑Fi, Bluetooth и AirDrop, режим модема, медиа-плитка, ползунки яркости и громкости, три нижние кнопки.',
    screen_open('light') + '<div class="wall wall--light"></div>' + finder('light', 'list', x=212, y=122, w=1260, h=712) + control_center() + menubar(active='cc') + dock() + '</div>'))

# 05 Launchpad
screens.append(('Launchpad', 'Полноэкранная сетка всех приложений 7×4 на размытых обоях: крупные иконки 106 px, поиск сверху, точки страниц внизу. Меню-бар и Dock скрыты.',
    screen_open('light', 'screen--lp') + launchpad() + '</div>'))

# 06 Центр уведомлений
screens.append(('Центр уведомлений', 'Правая панель с датой и временем, виджетами погоды, календаря и аккумуляторов и пятью карточками уведомлений. Dock остаётся поверх панели.',
    screen_open('light') + '<div class="wall wall--light wall--dim"></div>' + dock() + notification_center() + menubar(active='date') + '</div>'))

# 07 Экран блокировки
screens.append(('Экран блокировки', 'Крупные часы и дата по центру, размытые обои, аватар и поле пароля внизу. Меню-бар и Dock скрыты — как на реальном Mac до входа.',
    '<div class="screen screen--lock">' + lock_screen() + '</div>'))

# ───────────── Страница ─────────────
shots_html = ''
for i, (title, desc, body) in enumerate(screens, 1):
    shots_html += f'''<figure class="shot" data-n="{i:02d}">
      <div class="shot-frame">{body}</div>
      <figcaption><span class="fn">{i:02d}</span><h2>{title}</h2><p>{desc}</p></figcaption>
    </figure>'''

spec_html = '''<section class="spec">
  <h2>Спецификация</h2>
  <p class="sub">Метрики сняты со скриншотов 1920×1080; на экране Retina всё удваивается без потери резкости — иконки и обои векторные или в двойном разрешении.</p>
  <div class="spec-grid">
    <div class="spec-card">
      <h3>Сетка и метрики</h3>
      <table>
        <tr><td>Экран</td><td><b>1920×1080</b>, 1 pt = 1 px</td></tr>
        <tr><td>Меню-бар</td><td>28 px, текст 13 px, иконки 18 px, знак Q 18 px</td></tr>
        <tr><td>Окно Finder</td><td><b>1336×712</b>, радиус 12, тень 44/96, луч фокуса 84×3 px</td></tr>
        <tr><td>Сайдбар и заголовок</td><td>206 px; панель инструментов 52 px; шапка списка 29 px; строка 30 px</td></tr>
        <tr><td>Кнопки окна</td><td>40×30 px, значки 10 px, радиус 6 px, справа 6 px — как в Windows 11</td></tr>
        <tr><td>Строка пути</td><td>30 px, подписи 11,5 px</td></tr>
        <tr><td>Dock</td><td><b>74 px</b>, иконки 52 px, ячейка 54 px, зазор 5 px, радиус 20, низ 8 px, пилюля запуска 16×2,5 px</td></tr>
        <tr><td>Spotlight</td><td><b>760×422</b>, шапка 66 px, результаты 408 px, превью 352 px, радиус 17</td></tr>
        <tr><td>Пункт управления</td><td><b>360 px</b>, плитка 156 px, ползунок 46 px, нижние 80 px, радиус 21</td></tr>
        <tr><td>Launchpad</td><td>7×4, ячейка 150×187, иконка <b>106 px</b>, подпись 13,5 px, поиск 248×30</td></tr>
        <tr><td>Центр уведомлений</td><td><b>372 px</b>, виджеты 164 px, карточка уведомления 348×~78, радиусы 22/19</td></tr>
        <tr><td>Экран блокировки</td><td>часы 156 px, дата 22 px, аватар 76 px, поле 246×36</td></tr>
      </table>
    </div>
    <div class="spec-card">
      <h3>Цвет и материалы</h3>
      <div class="swatches">
        <span class="sw" style="background:#0A8278"></span><span class="sw" style="background:#0A8F82"></span><span class="sw" style="background:#07786F"></span><span class="sw" style="background:#22C7B4"></span><span class="sw" style="background:#48D7C5"></span><span class="sw" style="background:#1E1E20"></span><span class="sw" style="background:#F5F5F7"></span>
      </div>
      <table>
        <tr><td>Акцент «Аврора»</td><td><b>#0A8278</b>; выбранная строка — градиент #0A8F82 → #07786F; в тёмной теме #48D7C5</td></tr>
        <tr><td>Кнопки окна</td><td>глифы #3D3D42 / #D4D4DA; hover закрытия #C42B1C, остальных — rgba(0,0,0,.065)</td></tr>
        <tr><td>Луч фокуса</td><td>84×3 px по центру верхней кромки: #1EC7B4 → #7BEFE0, свечение 12 px</td></tr>
        <tr><td>Пилюли запуска</td><td>16×2,5 px в Dock: #22C7B4 → #0A9D8F; в тёмной теме #6CEBDA</td></tr>
        <tr><td>Текст</td><td>#1D1D1F; вторичный #6E6E73; третичный #86868B</td></tr>
        <tr><td>Окно, свет / тьма</td><td>#FFFFFF / #1E1E20; сайдбар — молочное стекло 78–80 % с blur 44</td></tr>
        <tr><td>Меню-бар</td><td>rgba(26,26,34,.16) + blur 24 saturate 1.8; текст с тенью 0 1 2</td></tr>
        <tr><td>Dock</td><td>белое стекло 26,5 % + blur 36 saturate 1.9; в тёмной теме — 38 %</td></tr>
        <tr><td>Панели Spotlight и ПУ</td><td>светлое стекло 84 % / 66 % + blur 46–56 saturate 1.8</td></tr>
        <tr><td>Тени окон</td><td>0 0 0 .5 rgba(0,0,0,.38), 0 1 3, 0 12 28, 0 44 96</td></tr>
        <tr><td>Обои</td><td>Два листа 1920×1080: «Рассвет» и «Ночь» — слоистые волны с контровым светом</td></tr>
      </table>
      <p class="spec-note"><b>Почему не чистая заливка:</b> в macOS стекло читается только когда под ним есть цвет и свет. Поэтому обои — генеративные волны с плавными градиентами, а стекло использует <b>blur + saturate</b> и полупрозрачную белую кромку.</p>
    </div>
    <div class="spec-card">
      <h3>Типографика</h3>
      <table>
        <tr><td>Системный шрифт</td><td>SF Pro Text / Display; в макете подключён <b>Inter Variable</b> с кириллицей и осью opsz — ближайшая открытая замена</td></tr>
        <tr><td>Меню-бар</td><td>13 px / 500; имя приложения 600</td></tr>
        <tr><td>Заголовок окна</td><td>15 px / 700, трекинг −1,8 %</td></tr>
        <tr><td>Список и сайдбар</td><td>13 px / 400; заголовки секций 11 px / 600 #86868B</td></tr>
        <tr><td>Шапка списка</td><td>11,5 px / 500 #75757A</td></tr>
        <tr><td>Spotlight</td><td>запрос 24 px / 400, трекинг −1,8 %; результат 13,5 px; превью 17 px / 650</td></tr>
        <tr><td>Пункт управления</td><td>плитки 12–13 px / 500–550</td></tr>
        <tr><td>Launchpad</td><td>подписи 13,5 px / 500, белые с тенью</td></tr>
        <tr><td>Центр уведомлений</td><td>время 46 px / 300, дата 17 px / 600, текст 12 px / 1,32</td></tr>
        <tr><td>Блокировка</td><td>время 156 px / 600, трекинг −5,5 %; дата 22 px / 600</td></tr>
      </table>
    </div>
    <div class="spec-card">
      <h3>Иконки и активы</h3>
      <table>
        <tr><td>Набор</td><td>39 векторных символов приложений и файлов + знак Q с лучом и три глифа кнопок окна</td></tr>
        <tr><td>Форма</td><td>суперэллипс <b>n = 5</b>, радиус 48 в поле 100×100 — сквиркл вместо простого roundrect</td></tr>
        <tr><td>Размеры</td><td>Dock 52 px, Launchpad 106 px, Finder 66 px, сайдбар 16 px, уведомления 38 px</td></tr>
        <tr><td>Свет и тень</td><td>верхний блик на градиенте + внутренняя кромка 1 px; внешняя тень 0 3 4 rgba(0,0,0,.30)</td></tr>
        <tr><td>Обои</td><td>Оригинальные генеративные листы 1920×1080, JPEG q94; не копии обоев Apple</td></tr>
        <tr><td>Шрифт</td><td>Inter Variable (SIL OFL), 344 КБ, лежит в <b>macos-assets/</b></td></tr>
        <tr><td>Честно об Apple</td><td>Знак Q, иконки и обои оригинальные; логотип Apple и бинарные ресурсы macOS не используются. Кнопки окна вдохновлены Windows 11 и нарисованы заново</td></tr>
      </table>
      <p class="spec-note"><b>Живое стекло.</b> Слои: обои → окно → меню-бар/Dock → Spotlight/панели → уведомления → экран блокировки. Каждый стеклянный слой имеет blur 24–56 px, saturate 1.45–1.9 и белую кромку 0,5 px; на слабом железе blur можно снизить до 16–20 px.</p>
    </div>
  </div>
  <div class="spec-card" style="margin-top:16px">
    <h3>Соответствие macOS и границы</h3>
    <table>
      <tr><td>Каркас macOS</td><td>Структура меню-бара и Dock, заголовок Finder, сайдбар с тегами, списочный и иконный виды, строка пути, Spotlight с превью, Пункт управления из девяти модулей, Launchpad 7×4, Центр уведомлений с виджетами, экран блокировки с крупными часами.</td></tr>
      <tr><td>Характер QAH</td><td>Вместо светофора — кнопки окна как в Windows 11; вместо яблока — знак Q с лучом; системный синий заменён на аврору #0A8278; на кромке активного окна — луч фокуса; в Dock — пилюли запуска; кнопки связи в Пункте управления бирюзовые.</td></tr>
      <tr><td>Отличается от macOS</td><td>Шрифт Inter вместо SF Pro; обои, иконки и знак оригинальные. Это не побитовая копия ресурсов Apple; на Mac с установленным SF Pro стек шрифтов подхватит его первым.</td></tr>
      <tr><td>Что дальше</td><td>Mission Control, Stage Manager, диалоги сохранения и контекстные меню; тёмные варианты Spotlight, Пункта управления, Launchpad и Центра уведомлений; анимации открытия (масштаб от иконки, пружина 0,24 с).</td></tr>
    </table>
  </div>
</section>'''

html = f'''<!doctype html>
<html lang="ru">
<head>
<meta charset="utf-8">
<title>macOS × QAH — концепция интерфейса QAH/COS</title>
<meta name="viewport" content="width=1280">
<link rel="stylesheet" href="css/macos.css">
</head>
<body>
{ICONS}
<div class="page">
  <header class="masthead">
    <div>
      <div class="kicker">QAH · COS — концепция «macOS × QAH» · 01.01.2027</div>
      <h1>macOS <span class="x">×</span> QAH</h1>
      <p class="lead">macOS-каркас, но не копия: привычные <b>меню-бар, Finder, Dock, Spotlight, Пункт управления, Launchpad, Центр уведомлений и экран блокировки</b> — с характером QAH. Кнопки окна как в Windows 11, знак Q с лучом, аврора-акцент, луч фокуса и пилюли запуска в Dock. Семь экранов 1920×1080 на живом стекле и оригинальных иконках.</p>
    </div>
    <div class="meta">
      <div class="meta-row"><span>Экран</span><b>1920 × 1080</b></div>
      <div class="meta-row"><span>Экранов</span><b>7</b></div>
      <div class="meta-row"><span>Ориентир</span><b>macOS + Windows 11</b></div>
      <div class="meta-row"><span>Стекло</span><b>blur 24–56 · saturate 1.8</b></div>
      <div class="meta-row"><span>Иконки</span><b>39 векторных символов</b></div>
      <div class="meta-row"><span>Шрифт</span><b>Inter Variable · OFL</b></div>
    </div>
  </header>
  <div class="cards">
    <div class="card"><div class="n">01</div><h3>Каркас macOS, характер QAH</h3><p>Меню-бар 28 px, Finder 1336×712, Dock 74 px — пропорции macOS. Но кнопки окна как в Windows 11, знак Q с лучом, аврора-акцент, луч фокуса и пилюли запуска — уже QAH.</p></div>
    <div class="card"><div class="n">02</div><h3>Настоящее стекло</h3><p>Меню-бар, Dock, панели и сайдбар размывают обои и окна: blur 24–56 px с насыщением 1.45–1.9, белой кромкой 0,5 px и мягкими многослойными тенями.</p></div>
    <div class="card"><div class="n">03</div><h3>Свои иконки, обои и знак</h3><p>39 символов нарисованы вектором в сквирклах n = 5: Finder, Safari, «Сообщения», «Фото», «Заметки» и другие. Обои и знак Q с лучом оригинальные; яблока Apple в кадре нет.</p></div>
  </div>
  {shots_html}
  {spec_html}
  <footer class="foot"><span>QAH · COS — «macOS × QAH». Иконки, обои и знак Q оригинальные; Apple, macOS, Finder, Safari — товарные знаки Apple Inc.</span><span>macos.html · css/macos.css · macos-assets/ · 1920×1080</span></footer>
</div>
</body>
</html>
'''

open(os.path.join(ROOT, 'macos.html'), 'w', encoding='utf-8').write(html)
print('macos.html written:', len(html), 'chars;', len(screens), 'screens; icons inline:', len(ICONS))
