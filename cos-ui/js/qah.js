(() => {
  const stage = document.getElementById('stage');
  const states = ['desk', 'menu', 'cmd', 'curtain', 'stage', 'spaces', 'chat'];
  const params = new URLSearchParams(location.search);
  const capture = params.has('capture');
  const $ = (sel, root = document) => root.querySelector(sel);
  const $$ = (sel, root = document) => Array.from(root.querySelectorAll(sel));
  const esc = (s) => String(s).replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
  const icon = (name, cls = 'ui') => `<svg class="${cls}" aria-hidden="true"><use href="#${name}"></use></svg>`;
  const clamp = (v, min, max) => Math.min(max, Math.max(min, v));

  const el = {
    viewport: $('#viewport'), ribbon: $('.ribbon'), cap: $('.cap'), app: $('.app'), peek: $('.peek'), scrim: $('.scrim'),
    cmd: $('.cmd'), curtain: $('.curtain'), spaces: $('.spaces'), chat: $('.chat'), stageview: $('.stageview'),
    menuDrop: $('.menu-drop'), menuTrigger: $('#qah-menu-trigger'),
    cmdInput: $('#qah-cmd-input'), cmdResults: $('#qah-cmd-results'), cmdMetaTitle: $('#qah-cmd-meta-title'),
    cmdMetaSub: $('#qah-cmd-meta-sub'), cmdRows: $('#qah-cmd-rows'), cmdStatus: $('#qah-cmd-status'), cmdPreview: $('#qah-cmd-preview'),
    chatForm: $('#qah-chat-form'), chatInput: $('#qah-chat-input'), chatMsgs: $('#qah-chat-msgs'),
    progress: $('#qah-progress'), volume: $('#qah-volume'), playBtn: $('#qah-play'), muteBtn: $('#qah-mute'), queueToggle: $('#qah-queue-toggle'),
    demoHelp: $('#qah-demo-help'), demoNav: $('#qah-demo-nav'), toast: $('#qah-toast'),
    flowLabel: $('[data-flow-label]'), rbTask: $('.rb-task'), rbTitle: $('[data-rb-title]'), rbSub: $('[data-rb-sub]'), rbMedia: $('.rb-media'),
  };

  let current = 'desk';
  let ancestors = [];
  let lastTrigger = null;
  let demoOpen = false;

  /* ── каркас и масштаб 1920×1080 ─────────────────────────── */
  function fit() {
    const s = Math.min(window.innerWidth / 1920, window.innerHeight / 1080);
    stage.style.transform = `translate(-50%, -50%) scale(${s})`;
  }
  window.addEventListener('resize', fit);
  fit();

  /* ── уведомления-тосты ──────────────────────────────────── */
  let toastTimer = null;
  function toast(text) {
    if (!el.toast) return;
    el.toast.textContent = text;
    el.toast.classList.add('is-on');
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => el.toast.classList.remove('is-on'), 2400);
  }

  /* ── слои, инертность, aria ─────────────────────────────── */
  const layerRules = [
    [el.cap, ['desk', 'menu']],
    [el.app, ['desk', 'menu']],
    [el.peek, ['desk', 'menu']],
    [el.ribbon, ['desk', 'menu', 'cmd', 'curtain', 'spaces', 'chat']],
    [el.cmd, ['cmd']],
    [el.curtain, ['curtain']],
    [el.spaces, ['spaces']],
    [el.chat, ['chat']],
    [el.stageview, ['stage']],
    [el.menuDrop, ['menu']],
  ];

  function syncLayers(name) {
    for (const [node, allowed] of layerRules) {
      if (!node) continue;
      const active = allowed.includes(name);
      node.inert = !active;
      if (active) node.removeAttribute('inert');
      else node.setAttribute('inert', '');
      if (active) node.removeAttribute('aria-hidden');
      else node.setAttribute('aria-hidden', 'true');
    }
  }

  function syncTriggers(name) {
    $$('[data-toggle][aria-expanded]').forEach(btn => {
      btn.setAttribute('aria-expanded', String(btn.dataset.toggle === name));
    });
    if (el.menuTrigger) el.menuTrigger.setAttribute('aria-expanded', String(name === 'menu'));
    $$('#qah-demo-nav [data-state]').forEach(b => {
      const on = b.dataset.state === name;
      b.classList.toggle('on', on);
      if (on) b.setAttribute('aria-current', 'true');
      else b.removeAttribute('aria-current');
    });
  }

  function applyState(name) {
    current = name;
    document.body.className = 'state-' + name + (capture ? ' capture' : '');
    syncLayers(name);
    syncTriggers(name);
    if (name === 'stage') scheduleIdle();
    else clearIdle();
  }

  /* ── фокус ──────────────────────────────────────────────── */
  function tryFocus(node) {
    if (!node || !node.isConnected) return false;
    if (node.closest && node.closest('[inert]')) return false;
    try { node.focus({ preventScroll: true }); } catch { try { node.focus(); } catch { return false; } }
    return document.activeElement === node;
  }

  function defaultTriggerFor(name) {
    return ({
      stage: $('.rb-play'), chat: $('.rb-ai'), cmd: $('.rb-app--console'),
      curtain: $('.rb-time'), spaces: $('.rb-launch'), menu: el.menuTrigger,
    })[name] || null;
  }

  function restoreFocus(leaving, preferred = null) {
    requestAnimationFrame(() => {
      let target = preferred || lastTrigger;
      if (tryFocus(target)) return;
      target = defaultTriggerFor(leaving);
      if (tryFocus(target)) return;
      try { el.app.focus({ preventScroll: true }); } catch { /* пусто */ }
    });
  }

  function focusLayer(name) {
    requestAnimationFrame(() => {
      if (current !== name) return;
      if (name === 'cmd') {
        el.cmdInput.focus({ preventScroll: true });
        if (capture) el.cmdInput.setSelectionRange(0, 0);
        else el.cmdInput.select();
      } else if (name === 'chat') {
        el.chatInput.focus({ preventScroll: true });
        el.chatMsgs.scrollTop = el.chatMsgs.scrollHeight;
      } else if (name === 'stage') {
        el.stageview.focus({ preventScroll: true });
      } else if (name === 'curtain') {
        el.curtain.focus({ preventScroll: true });
      } else if (name === 'spaces') {
        el.spaces.focus({ preventScroll: true });
      } else if (name === 'menu') {
        if (document.activeElement !== el.menuTrigger) el.menuTrigger.focus({ preventScroll: true });
      }
    });
  }

  /* ── состояния и история ────────────────────────────────── */
  function parseHash() {
    const n = location.hash.slice(1);
    return states.includes(n) ? n : 'desk';
  }

  function writeHistory(push = true) {
    if (capture || !window.history || !history.pushState) return;
    const data = { qah: true, state: current, ancestors: ancestors.slice() };
    const url = '#' + current;
    try {
      if (push) history.pushState(data, '', url);
      else history.replaceState(data, '', url);
    } catch { /* file:// и строгие песочницы */ }
  }

  function setOrigin(node, prop, trigger, width) {
    if (!node) return;
    let origin = '50%';
    if (trigger && stage.getBoundingClientRect) {
      const sr = stage.getBoundingClientRect();
      const r = trigger.getBoundingClientRect();
      if (sr.width && r.width) {
        const scale = sr.width / 1920;
        const xStage = (r.left + r.width / 2 - sr.left) / scale;
        origin = Math.round(clamp(xStage - (1920 - width) / 2, 60, width - 60)) + 'px';
      }
    }
    node.style.setProperty(prop, origin);
  }

  function openState(name, opts = {}) {
    if (!states.includes(name)) name = 'desk';
    const { mode = 'push', trigger = null, focus = true, focusEl = null, history: useHistory = true } = opts;
    if (name === current) {
      if (focusEl) tryFocus(focusEl);
      return;
    }
    if (trigger) lastTrigger = trigger;
    else if (current === 'desk' && document.activeElement && document.activeElement !== document.body) {
      const a = document.activeElement;
      if (!(a.closest && a.closest('#qah-demo-nav'))) lastTrigger = a;
    }
    let nextAnc;
    if (name === 'desk' || mode === 'root') nextAnc = [];
    else if (mode === 'replace') nextAnc = ancestors.filter(s => s !== name && s !== 'cmd');
    else if (mode === 'push') nextAnc = current === 'desk' ? [] : [...ancestors, current];
    else nextAnc = ancestors.slice();
    nextAnc = nextAnc.filter((s, i, a) => s !== 'desk' && s !== name && a.indexOf(s) === i);

    if (name === 'cmd') setOrigin(el.cmd, '--cmd-ox', trigger, 920);
    if (name === 'curtain') setOrigin(el.curtain, '--curtain-ox', trigger, 1280);

    const opened = true;
    commit(name, nextAnc, { push: useHistory, opened, focus, focusEl });
    if (name === 'cmd') resetCmd();
  }

  function commit(name, nextAncestors, { push = true, opened = false, focus = true, focusEl = null } = {}) {
    const leaving = current;
    current = name;
    ancestors = nextAncestors;
    applyState(name);
    if (push) writeHistory(true);
    if (!focus) return;
    if (name === 'desk') {
      restoreFocus(leaving, focusEl);
    } else if (opened) {
      if (focusEl) requestAnimationFrame(() => tryFocus(focusEl));
      else focusLayer(name);
    } else {
      focusLayer(name);
    }
  }

  function back() {
    if (current === 'desk') return;
    const leaving = current;
    const next = ancestors.length ? ancestors[ancestors.length - 1] : 'desk';
    const nextAnc = ancestors.slice(0, -1).filter(s => s !== next);
    commit(next, nextAnc, { opened: false, focus: true });
  }

  function toggle(name, trigger = null) {
    if (!states.includes(name)) return;
    if (current === name) back();
    else openState(name, { mode: 'push', trigger });
  }

  function setStateRoot(name) {
    openState(name, { mode: 'root', trigger: null });
  }

  window.addEventListener('popstate', (ev) => {
    if (capture) return;
    const st = ev.state && ev.state.qah ? ev.state : null;
    const name = st && states.includes(st.state) ? st.state : parseHash();
    let nextAnc = st && Array.isArray(st.ancestors) ? st.ancestors.filter(s => states.includes(s) && s !== 'desk' && s !== name) : [];
    nextAnc = nextAnc.filter((s, i, a) => a.indexOf(s) === i);
    if (name === current && nextAnc.join('|') === ancestors.join('|')) return;
    const leaving = current;
    current = name;
    ancestors = nextAnc;
    applyState(name);
    if (name === 'desk') restoreFocus(leaving);
    else focusLayer(name);
  });

  window.addEventListener('hashchange', () => {
    if (capture) return;
    const h = parseHash();
    if (h === current) return;
    const leaving = current;
    current = h;
    ancestors = [];
    applyState(h);
    if (h === 'desk') restoreFocus(leaving);
    else focusLayer(h);
  });

  /* ── панель сценариев (?) ───────────────────────────────── */
  function setDemo(open, { focusNav = false } = {}) {
    demoOpen = !!open;
    if (!el.demoNav) return;
    el.demoNav.classList.toggle('is-open', demoOpen);
    el.demoNav.inert = !demoOpen;
    if (demoOpen) el.demoNav.removeAttribute('inert');
    else el.demoNav.setAttribute('inert', '');
    el.demoNav.setAttribute('aria-hidden', String(!demoOpen));
    if (el.demoHelp) el.demoHelp.setAttribute('aria-expanded', String(demoOpen));
    if (demoOpen && focusNav) {
      requestAnimationFrame(() => {
        const btn = el.demoNav.querySelector('button.on') || el.demoNav.querySelector('button');
        if (btn) btn.focus({ preventScroll: true });
      });
    }
    if (!demoOpen && el.demoNav.contains(document.activeElement) && el.demoHelp) {
      el.demoHelp.focus({ preventScroll: true });
    }
  }

  /* ── потоки ─────────────────────────────────────────────── */
  const flowOrder = ['work', 'quiet', 'night'];
  const flows = {
    work: { name: 'Смета 2027', tip: 'Поток «Смета 2027» · все окна' },
    quiet: { name: 'Тихий шум', tip: 'Поток «Тихий шум» · все окна' },
    night: { name: 'Ночь', tip: 'Поток «Ночь» · все окна' },
  };
  let activeFlow = 'work';
  let wheelLock = false;

  function setFlow(id, { announce = false, focusSpaces = false } = {}) {
    if (!flows[id]) return;
    const changed = activeFlow !== id;
    activeFlow = id;
    $$('.space').forEach(s => {
      const on = s.dataset.flow === id;
      s.classList.toggle('is-current', on);
      if (on) s.setAttribute('aria-current', 'true');
      else s.removeAttribute('aria-current');
    });
    if (el.flowLabel) el.flowLabel.textContent = flows[id].name;
    if (el.rbTask) el.rbTask.dataset.tip = flows[id].tip;
    if (announce && changed) toast('Поток «' + flows[id].name + '»');
    if (focusSpaces) el.spaces.focus({ preventScroll: true });
  }

  function cycleFlow(dir) {
    const i = flowOrder.indexOf(activeFlow);
    const next = flowOrder[(i + dir + flowOrder.length) % flowOrder.length];
    setFlow(next, { announce: true, focusSpaces: true });
  }

  /* ── часы и дата ────────────────────────────────────────── */
  let clockTimer = null;
  function writeClock(hm, shortDate, longDate) {
    $$('[data-clock]').forEach(n => { n.textContent = hm; });
    $$('[data-date]').forEach(n => { n.textContent = shortDate; });
    $$('[data-date-long]').forEach(n => { n.textContent = longDate; });
  }
  function updateClock() {
    if (capture) { writeClock('18:44', 'сб, 2 янв.', 'суббота, 2 января'); return; }
    const d = new Date();
    const hm = `${String(d.getHours()).padStart(2, '0')}:${String(d.getMinutes()).padStart(2, '0')}`;
    let shortDate = 'сб, 2 янв.';
    let longDate = 'суббота, 2 января';
    try {
      shortDate = d.toLocaleDateString('ru-RU', { weekday: 'short', day: 'numeric', month: 'short' }).replace(/\s*г\.?$/, '');
      longDate = d.toLocaleDateString('ru-RU', { weekday: 'long', day: 'numeric', month: 'long' });
    } catch { /* оставляем запасной вариант */ }
    writeClock(hm, shortDate, longDate);
  }

  /* ── плеер сцены ────────────────────────────────────────── */
  const tracks = [
    { title: 'Северный свет', artist: 'Мираж', album: 'Полярный день', duration: 204, cover: 'linear-gradient(140deg, #e6a176, #8c4c35 62%, #2c1b17)' },
    { title: 'Стеклянный дождь', artist: 'Orfei', album: 'Стекло', duration: 242, cover: 'linear-gradient(140deg, #5ac9ba, #1d6a65 60%, #e59a74)' },
    { title: 'Тёплый шум', artist: 'Kepler', album: 'Тихий канал', duration: 248, cover: 'url("qah-assets/cover.jpg") center / cover no-repeat' },
    { title: 'После полуночи', artist: 'Nuar', album: 'Полночь', duration: 226, cover: 'linear-gradient(140deg, #2c6f8b, #173a56 60%, #927cae)' },
    { title: 'Тихий канал', artist: 'Kepler', album: 'Тихий канал', duration: 312, cover: 'linear-gradient(140deg, #85a9a2, #375952 60%, #1a2b2d)' },
  ];
  let trackIndex = 2;
  let position = 102;
  let playing = true;
  let volume = 68;
  let muted = false;

  const fmtTime = (sec) => {
    const s = Math.max(0, Math.floor(sec));
    return `${Math.floor(s / 60)}:${String(s % 60).padStart(2, '0')}`;
  };

  function setRangeFill(input, pct) {
    if (!input) return;
    input.style.setProperty('--p', clamp(pct, 0, 100).toFixed(2) + '%');
  }

  function updateQueue() {
    $$('.st-track').forEach((btn, i) => {
      const on = i === trackIndex;
      btn.classList.toggle('is-on', on);
      if (on) btn.setAttribute('aria-current', 'true');
      else btn.removeAttribute('aria-current');
      const cover = $('.st-track__cover', btn);
      if (cover) cover.style.background = tracks[i].cover;
      btn.querySelectorAll('.st-eq, .st-track__dur').forEach(n => n.remove());
      const tail = document.createElement('span');
      if (on) {
        tail.className = 'st-eq';
        tail.innerHTML = '<i></i><i></i><i></i><i></i>';
      } else {
        tail.className = 'st-track__dur';
        tail.textContent = fmtTime(tracks[i].duration);
      }
      btn.appendChild(tail);
    });
  }

  function renderPlayer() {
    const t = tracks[trackIndex];
    const elapsed = fmtTime(position);
    const total = fmtTime(t.duration);
    const pct = t.duration ? (position / t.duration) * 100 : 0;

    if (el.progress) {
      el.progress.max = String(t.duration);
      el.progress.value = String(Math.floor(position));
      setRangeFill(el.progress, pct);
    }
    $$('[data-elapsed]').forEach(n => { n.textContent = elapsed; });
    $$('[data-duration]').forEach(n => { n.textContent = total; });

    $$('[data-now-title]').forEach(n => { n.textContent = t.title; });
    $$('[data-now-sub]').forEach(n => { n.textContent = `${t.artist} · альбом «${t.album}»`; });
    $$('[data-tp-title]').forEach(n => { n.textContent = t.title; });
    $$('[data-tp-artist]').forEach(n => { n.textContent = t.artist; });
    const tpCover = $('.st-tp__cover');
    if (tpCover) tpCover.style.background = t.cover;

    if (el.playBtn) {
      el.playBtn.innerHTML = icon(playing ? 'u-pause' : 'u-play');
      el.playBtn.setAttribute('aria-label', playing ? 'Пауза' : 'Воспроизвести');
      el.playBtn.dataset.tip = (playing ? 'Пауза' : 'Воспроизвести') + ' · Space';
    }
    if (el.muteBtn) {
      el.muteBtn.classList.toggle('is-muted', muted);
      el.muteBtn.setAttribute('aria-label', muted ? 'Включить звук' : 'Выключить звук');
      el.muteBtn.dataset.tip = (muted ? 'Включить звук' : 'Выключить звук') + ' · M';
    }
    if (el.volume) {
      const shown = muted ? 0 : volume;
      el.volume.value = String(shown);
      setRangeFill(el.volume, shown);
    }
    if (el.rbMedia) el.rbMedia.classList.toggle('is-paused', !playing);
    if (el.rbTitle) el.rbTitle.textContent = t.title;
    if (el.rbSub) el.rbSub.textContent = `${t.artist} · ${elapsed}`;
    const rbCover = $('.rb-cover');
    if (rbCover) rbCover.style.background = t.cover;
  }


  function togglePlay() {
    playing = !playing;
    renderPlayer();
    wake();
  }
  function seekBy(delta) {
    position = clamp(position + delta, 0, tracks[trackIndex].duration);
    renderPlayer();
    wake();
  }
  function setPosition(sec) {
    position = clamp(Math.round(Number(sec) || 0), 0, tracks[trackIndex].duration);
    renderPlayer();
  }
  function setVolumeValue(v) {
    volume = clamp(Math.round(Number(v) || 0), 0, 100);
    muted = false;
    renderPlayer();
    wake();
  }
  function changeVolume(delta) {
    volume = clamp(volume + delta, 0, 100);
    if (volume > 0) muted = false;
    renderPlayer();
    wake();
  }
  function toggleMute() {
    muted = !muted;
    renderPlayer();
    wake();
  }
  function stepTrack(dir, { auto = false } = {}) {
    if (dir < 0 && position > 3 && !auto) {
      position = 0;
      renderPlayer();
      return;
    }
    trackIndex = (trackIndex + dir + tracks.length) % tracks.length;
    position = 0;
    if (auto) playing = true;
    updateQueue();
    renderPlayer();
    wake();
  }
  function setTrack(i, { autoplay = true } = {}) {
    const idx = ((Number(i) || 0) % tracks.length + tracks.length) % tracks.length;
    trackIndex = idx;
    position = 0;
    if (autoplay) playing = true;
    updateQueue();
    renderPlayer();
    wake();
  }
  function tick() {
    if (!playing) return;
    const t = tracks[trackIndex];
    position += 1;
    if (position >= t.duration) {
      trackIndex = (trackIndex + 1) % tracks.length;
      position = 0;
      updateQueue();
    }
    renderPlayer();
  }
  function toggleQueue() {
    if (!el.stageview) return;
    const hidden = el.stageview.classList.toggle('is-queue-hidden');
    if (el.queueToggle) el.queueToggle.setAttribute('aria-pressed', String(hidden));
    toast(hidden ? 'Очередь скрыта · Q' : 'Очередь показана · Q');
    wake();
  }

  /* ── сцена: жест, фон, пауза бездействия ────────────────── */
  let idleTimer = null;
  let idleDelay = 5000;
  let lastWake = 0;
  let drag = null;
  let suppressStageClick = false;

  function clearIdle() {
    if (idleTimer) { clearTimeout(idleTimer); idleTimer = null; }
    if (el.stageview) el.stageview.classList.remove('is-idle');
  }
  function scheduleIdle() {
    if (idleTimer) { clearTimeout(idleTimer); idleTimer = null; }
    if (!el.stageview) return;
    el.stageview.classList.remove('is-idle');
    if (capture) return;
    idleTimer = setTimeout(() => {
      idleTimer = null;
      if (current === 'stage' && !drag) el.stageview.classList.add('is-idle');
      else if (current === 'stage') scheduleIdle();
    }, idleDelay);
  }
  function wake() {
    if (current !== 'stage' || !el.stageview) return;
    const now = performance.now();
    if (now - lastWake < 100 && !el.stageview.classList.contains('is-idle')) return;
    lastWake = now;
    scheduleIdle();
  }

  if (el.stageview) {
    el.stageview.addEventListener('pointermove', wake, { passive: true });
    el.stageview.addEventListener('pointerdown', (e) => {
      wake();
      if (current !== 'stage' || e.button !== 0) return;
      if (e.target.closest('button, input, .st-transport, .st-queue, .st-top')) return;
      drag = { x: e.clientX, y: e.clientY, dy: 0, dx: 0, id: e.pointerId, moved: false };
      try { el.stageview.setPointerCapture(e.pointerId); } catch { /* пусто */ }
    });
    el.stageview.addEventListener('pointermove', (e) => {
      if (!drag || e.pointerId !== drag.id) return;
      const dy = Math.max(0, e.clientY - drag.y);
      const dx = Math.abs(e.clientX - drag.x);
      if (!drag.moved && dy < 5 && dx < 5) return;
      if (dy > dx * 0.75) {
        drag.moved = true;
        drag.dy = dy;
        drag.dx = dx;
        suppressStageClick = true;
        el.stageview.style.transition = 'none';
        el.stageview.style.transform = `translateY(${Math.min(dy, 220)}px)`;
        el.stageview.style.opacity = String(Math.max(0.35, 1 - dy / 520));
      }
    });
  }
  function endDrag(e) {
    if (!drag) return;
    if (e && e.pointerId !== undefined && e.pointerId !== drag.id) return;
    const d = drag;
    drag = null;
    if (!el.stageview) return;
    el.stageview.style.transition = '';
    el.stageview.style.transform = '';
    el.stageview.style.opacity = '';
    if (d.moved && d.dy > 90 && current === 'stage') back();
    setTimeout(() => { suppressStageClick = false; }, 60);
  }
  window.addEventListener('pointerup', endDrag);
  window.addEventListener('pointercancel', endDrag);

  if (el.stageview) {
    el.stageview.addEventListener('click', (e) => {
      if (current !== 'stage') return;
      const playerBtn = e.target.closest('[data-player]');
      if (playerBtn) {
        e.preventDefault();
        const action = playerBtn.dataset.player;
        if (action === 'toggle') togglePlay();
        else if (action === 'next') stepTrack(1);
        else if (action === 'prev') stepTrack(-1);
        wake();
        return;
      }
      const track = e.target.closest('.st-track[data-track]');
      if (track) {
        setTrack(Number(track.dataset.track));
        return;
      }
      if (e.target.closest('#qah-mute')) { toggleMute(); return; }
      if (e.target.closest('#qah-queue-toggle')) { toggleQueue(); return; }
      if (suppressStageClick) return;
      if (e.target.closest('button, input, .st-transport, .st-queue, .st-now, .st-clock, .st-top')) return;
      back();
    });
  }

  if (el.progress) {
    el.progress.addEventListener('input', () => { setPosition(el.progress.value); wake(); });
  }
  if (el.volume) {
    el.volume.addEventListener('input', () => { setVolumeValue(el.volume.value); });
  }

  /* ── командная строка ───────────────────────────────────── */
  function openDeskWithToast(message) {
    openState('desk', { mode: 'root', trigger: null, focusEl: el.app });
    if (message) toast(message);
  }
  function openFromCmd(name) {
    openState(name, { mode: name === 'desk' ? 'root' : 'replace', trigger: null, focusEl: name === 'desk' ? el.app : null });
  }

  const cmdItems = [
    {
      id: 'file-smeta', group: 'Лучшее', type: 'file', icon: 'px-file', iconType: 'px', key: '↵',
      title: 'Смета 2027.numbers', sub: 'Таблица · Документы · изменена в 17:55',
      keywords: 'смета 2027 numbers таблица документы файл смету сметой смете',
      preview: { title: 'Смета 2027.numbers', sub: '248 КБ · 1 янв. 2027, 17:55', rows: [['u-folder', 'Документы'], ['u-bookmark', 'Лежит в полке со 2 января'], ['u-clock', 'Открывали 4 раза за неделю']] },
      run: () => openDeskWithToast('Открыто: Смета 2027.numbers'),
    },
    {
      id: 'file-key', group: 'Лучшее', type: 'file', icon: 'px-file', iconType: 'px', key: '↵',
      title: 'Концепция интерфейса.key', sub: 'Презентация · Документы · 30 дек. 2026',
      keywords: 'концепция интерфейса keynote презентация документы файл',
      preview: { title: 'Концепция интерфейса.key', sub: '14,2 МБ · 30 дек. 2026, 20:15', rows: [['u-folder', 'Документы'], ['u-clock', 'Изменён 30 декабря'], ['u-info', 'Презентация Keynote']] },
      run: () => openDeskWithToast('Открыто: Концепция интерфейса.key'),
    },
    {
      id: 'file-tz', group: 'Лучшее', type: 'file', icon: 'px-file', iconType: 'px', key: '↵',
      title: 'Техзадание.pdf', sub: 'Документ PDF · Документы · 29 дек. 2026',
      keywords: 'техзадание pdf документ документы файл',
      preview: { title: 'Техзадание.pdf', sub: '1,8 МБ · 29 дек. 2026, 16:40', rows: [['u-folder', 'Документы'], ['u-clock', 'Изменён 29 декабря'], ['u-info', 'Документ PDF']] },
      run: () => openDeskWithToast('Открыто: Техзадание.pdf'),
    },
    {
      id: 'file-notes', group: 'Лучшее', type: 'file', icon: 'px-note', iconType: 'px', key: '↵',
      title: 'Заметки.txt', sub: 'Текст · Документы · 27 дек. 2026',
      keywords: 'заметки текст txt документы файл план',
      preview: { title: 'Заметки.txt', sub: '4 КБ · 27 дек. 2026, 12:20', rows: [['u-folder', 'Документы'], ['u-clock', 'Изменён 27 декабря'], ['u-info', 'Текстовый файл']] },
      run: () => openDeskWithToast('Открыто: Заметки.txt'),
    },
    {
      id: 'file-poster', group: 'Лучшее', type: 'file', icon: 'px-brush', iconType: 'px', key: '↵',
      title: 'Афиша «Тихий шум».png', sub: 'Изображение PNG · Документы · 9 дек. 2026',
      keywords: 'афиша тихий шум png изображение холст документы файл',
      preview: { title: 'Афиша «Тихий шум».png', sub: '4,4 МБ · 9 дек. 2026, 19:20', rows: [['u-folder', 'Документы'], ['u-clock', 'Изменён 9 декабря'], ['u-info', 'Изображение PNG']] },
      run: () => openDeskWithToast('Открыто: Афиша «Тихий шум».png'),
    },
    {
      id: 'act-numbers', group: 'Действия', type: 'action', icon: 'u-arrow-ur', iconType: 'ui', line: true, key: '⌘↵',
      title: 'Открыть в Числах', sub: 'Смета 2027.numbers', related: 'file-smeta',
      keywords: 'открыть числа смета',
      run: () => openDeskWithToast('Смета 2027.numbers открыта в Числах'),
    },
    {
      id: 'act-share', group: 'Действия', type: 'action', icon: 'u-share', iconType: 'ui', line: true,
      title: 'Поделиться с командой', sub: 'Ссылка на «Смету 2027»', related: 'file-smeta',
      keywords: 'поделиться командой ссылка смета',
      run: () => toast('Ссылка на «Смету 2027» скопирована'),
    },
    {
      id: 'act-pin', group: 'Действия', type: 'action', icon: 'u-bookmark', iconType: 'ui', line: true,
      title: 'Добавить в полку и открыть', sub: 'Смета 2027.numbers', related: 'file-smeta',
      keywords: 'полка закрепить добавить смета',
      run: () => toast('«Смета 2027.numbers» уже закреплена в полке'),
    },
    {
      id: 'app-numbers', group: 'Приложение', type: 'action', icon: 'px-gauge', iconType: 'px', line: true,
      title: 'Числа — открыть «Смету 2027»', sub: 'Приложение · таблица', keywords: 'числа приложение смета таблица открыть',
      run: () => openDeskWithToast('Смета 2027.numbers открыта в Числах'),
    },
    {
      id: 'nav-stage', group: 'Перейти', type: 'action', icon: 'u-play', iconType: 'ui', line: true,
      title: 'Открыть сцену — Тёплый шум', sub: 'Плеер во весь экран', keywords: 'сцена музыка плеер трек открыть теплый шум',
      run: () => openFromCmd('stage'),
    },
    {
      id: 'nav-spaces', group: 'Перейти', type: 'action', icon: 'u-layers', iconType: 'ui', line: true,
      title: 'Открыть «Потоки»', sub: 'Окна по задачам', keywords: 'потоки окна задачи пространства открыть',
      run: () => openFromCmd('spaces'),
    },
    {
      id: 'nav-curtain', group: 'Перейти', type: 'action', icon: 'u-sliders', iconType: 'ui', line: true,
      title: 'Пульт и уведомления', sub: 'Шторка', keywords: 'шторка пульт настройки уведомления громкость яркость',
      run: () => openFromCmd('curtain'),
    },
    {
      id: 'nav-chat', group: 'Перейти', type: 'action', icon: 'u-spark', iconType: 'ui', line: true,
      title: 'Диалог QAH', sub: 'Спросить про файлы', keywords: 'диалог чат qah спросить ии помощник',
      run: () => openFromCmd('chat'),
    },
    {
      id: 'nav-desk', group: 'Перейти', type: 'action', icon: 'u-window', iconType: 'ui', line: true,
      title: 'Свернуть всё', sub: 'Вернуться на стол', keywords: 'свернуть закрыть стол рабочий стол домой',
      run: () => openFromCmd('desk'),
    },
    {
      id: 'nav-demo', group: 'Перейти', type: 'action', icon: 'u-info', iconType: 'ui', line: true,
      title: 'Показать сценарии', sub: 'Панель прототипа · ?', keywords: 'сценарии панель демо помощь подсказка',
      run: () => {
        openState('desk', { mode: 'root', trigger: null, focusEl: el.app });
        setDemo(true, { focusNav: true });
      },
    },
  ];
  cmdItems.forEach(it => {
    it.hay = `${it.title} ${it.sub} ${it.keywords}`.toLowerCase();
    const idx = cmdItems.indexOf(it);
    it.order = idx;
  });
  const groupOrder = ['Лучшее', 'Действия', 'Приложение', 'Перейти'];
  const cmdState = { items: [], selected: 0 };

  function sortCmd(items) {
    return [...items].sort((a, b) => groupOrder.indexOf(a.group) - groupOrder.indexOf(b.group) || a.order - b.order);
  }

  function filterCmd(query) {
    const q = query.trim().toLowerCase();
    const words = q.split(/\s+/).filter(Boolean);
    const direct = cmdItems.filter(it => !it.related && words.every(w => it.hay.includes(w)));
    if (!q) return sortCmd(direct).slice(0, 6);
    const topFile = direct.find(it => it.type === 'file') || null;
    const related = topFile ? cmdItems.filter(it => it.related === topFile.id) : [];
    const merged = [];
    for (const it of [...direct, ...related]) if (!merged.includes(it)) merged.push(it);
    return sortCmd(merged).slice(0, 8);
  }

  function defaultPreview(item) {
    if (item.type === 'file') {
      return { title: item.title, sub: item.sub, rows: [['u-folder', 'Документы'], ['u-clock', 'Изменён недавно'], ['u-info', 'Файл из индекса QAH']] };
    }
    return { title: item.title, sub: item.sub, rows: [['u-check', 'Enter — выполнить'], ['u-info', item.group + ' · прототип'], ['u-clock', 'Esc — вернуться назад']] };
  }

  function updateCmdPreview(item) {
    if (!el.cmdPreview) return;
    if (!item) {
      el.cmdMetaTitle.textContent = 'Ничего не найдено';
      el.cmdMetaSub.textContent = 'Измените запрос или нажмите Esc';
      el.cmdRows.innerHTML = '';
      return;
    }
    const pv = item.preview || defaultPreview(item);
    el.cmdMetaTitle.textContent = pv.title;
    el.cmdMetaSub.textContent = pv.sub;
    el.cmdRows.innerHTML = pv.rows.map(([ic, txt]) => `<div class="cmd-prev__row">${icon(ic, 'ui')}${esc(txt)}</div>`).join('');
  }

  function renderCmd({ reset = false } = {}) {
    if (!el.cmdInput || !el.cmdResults) return;
    const items = filterCmd(el.cmdInput.value);
    if (reset) cmdState.selected = 0;
    if (cmdState.selected >= items.length) cmdState.selected = Math.max(0, items.length - 1);
    if (cmdState.selected < 0) cmdState.selected = 0;
    cmdState.items = items;

    if (!items.length) {
      el.cmdResults.innerHTML = `<div class="cmd__empty">${icon('u-search', 'ui')}<b>Ничего не найдено</b><span>Попробуйте «сцена», «потоки» или «смета»</span></div>`;
    } else {
      let html = '';
      let group = '';
      items.forEach((it, idx) => {
        if (it.group !== group) {
          group = it.group;
          html += `<div class="cmd__label">${esc(group)}</div>`;
        }
        const selected = idx === cmdState.selected;
        html += `<button type="button" class="cmd-row${it.type === 'action' ? ' cmd-row--action' : ''}${selected ? ' is-sel' : ''}"` +
          ` role="option" id="qah-cmd-opt-${idx}" data-cmd-index="${idx}" aria-selected="${selected}">` +
          `<span class="${it.line ? 'cmd-row__ic cmd-row__ic--line' : 'cmd-row__ic'}">${icon(it.icon, it.iconType === 'ui' ? 'ui' : 'px')}</span>` +
          `<span class="cmd-row__txt"><b>${esc(it.title)}</b><span>${esc(it.sub)}</span></span>` +
          (it.key ? `<span class="cmd-row__key">${esc(it.key)}</span>` : '') +
          '</button>';
      });
      el.cmdResults.innerHTML = html;
    }

    const selectedItem = items[cmdState.selected];
    if (selectedItem) el.cmdInput.setAttribute('aria-activedescendant', 'qah-cmd-opt-' + cmdState.selected);
    else el.cmdInput.removeAttribute('aria-activedescendant');
    if (el.cmdStatus) el.cmdStatus.textContent = el.cmdInput.value.trim() ? `Найдено: ${items.length}` : 'Индекс готов · 13 файлов';
    updateCmdPreview(selectedItem);
    const selectedRow = el.cmdResults.querySelector('.cmd-row.is-sel');
    if (selectedRow && selectedRow.scrollIntoView) selectedRow.scrollIntoView({ block: 'nearest' });
  }

  function resetCmd() {
    if (!el.cmdInput) return;
    el.cmdInput.value = 'смета';
    renderCmd({ reset: true });
  }

  function moveCmd(delta) {
    const len = cmdState.items.length;
    if (!len) return;
    cmdState.selected = (cmdState.selected + delta + len) % len;
    renderCmd();
  }

  function executeCommand(item) {
    if (!item) return;
    item.run();
  }

  function runSelectedCmd() {
    const item = cmdState.items[cmdState.selected];
    if (item) executeCommand(item);
  }

  if (el.cmdInput) {
    el.cmdInput.addEventListener('input', () => {
      cmdState.selected = 0;
      renderCmd({ reset: true });
    });
    el.cmdInput.addEventListener('keydown', (e) => {
      if (e.key === 'ArrowDown') { e.preventDefault(); moveCmd(1); }
      else if (e.key === 'ArrowUp') { e.preventDefault(); moveCmd(-1); }
      else if (e.key === 'Enter') { e.preventDefault(); runSelectedCmd(); }
      else if (e.key === 'Home' && !e.shiftKey) { e.preventDefault(); cmdState.selected = 0; renderCmd(); }
      else if (e.key === 'End' && !e.shiftKey) { e.preventDefault(); cmdState.selected = Math.max(0, cmdState.items.length - 1); renderCmd(); }
    });
  }
  if (el.cmdResults) {
    el.cmdResults.addEventListener('mousemove', (e) => {
      const row = e.target.closest('.cmd-row');
      if (!row) return;
      const idx = Number(row.dataset.cmdIndex);
      if (Number.isFinite(idx) && idx !== cmdState.selected) {
        cmdState.selected = idx;
        renderCmd();
      }
    });
    el.cmdResults.addEventListener('click', (e) => {
      const row = e.target.closest('.cmd-row');
      if (!row) return;
      const idx = Number(row.dataset.cmdIndex);
      if (!Number.isFinite(idx)) return;
      cmdState.selected = idx;
      executeCommand(cmdState.items[idx]);
    });
  }

  /* ── диалог QAH ─────────────────────────────────────────── */
  function nowHM() {
    if (capture) return '18:44';
    const d = new Date();
    return `${String(d.getHours()).padStart(2, '0')}:${String(d.getMinutes()).padStart(2, '0')}`;
  }

  function appendChat(role, text) {
    if (!el.chatMsgs) return null;
    const wrap = document.createElement('div');
    if (role === 'user') {
      wrap.className = 'msg-user';
      wrap.textContent = text;
      const meta = document.createElement('div');
      meta.className = 'msg-meta';
      meta.textContent = nowHM();
      wrap.appendChild(meta);
    } else {
      wrap.className = 'msg-ai is-new';
      wrap.innerHTML = `<span class="msg-ai__av">${icon('px-q', 'px')}</span><div class="msg-ai__body"><div class="msg-ai__bubble"></div></div>`;
      wrap.querySelector('.msg-ai__bubble').textContent = text;
    }
    el.chatMsgs.appendChild(wrap);
    el.chatMsgs.scrollTop = el.chatMsgs.scrollHeight;
    return wrap;
  }

  function replyFor(q) {
    const s = q.toLowerCase();
    const t = tracks[trackIndex];
    if (/напомн|19:00|будильник/.test(s)) {
      return 'Напоминание на 19:00 уже стоит. Файл закреплён в полке — повторять не нужно.';
    }
    if (/смет|итог|строк|сумм|пересчит|печат/.test(s)) {
      if (/пересчит|итог/.test(s)) return 'Пересчитал: 12 строк, итог — 486 000 ₽. Статья «Печать» выросла на 18% к декабрю.';
      if (/отправ|ане/.test(s)) return 'Собрал короткое письмо Ане со ссылкой на «Смету 2027» и приложил файл. Отправить?';
      if (/копи/.test(s)) return 'Сделал копию «Смета 2027 — копия.numbers» и положил рядом в «Документы».';
      return 'В «Смете 2027» 12 строк, итог — 486 000 ₽. Сильнее всего выросла статья «Печать»: +18% к декабрю.';
    }
    if (/сцен|музык|трек|играет|песн|плеер/.test(s)) {
      return `Сейчас ${playing ? 'играет' : 'на паузе'} «${t.title}» — ${t.artist}, ${fmtTime(position)} из ${fmtTime(t.duration)}.`;
    }
    if (/поток|окн|задач/.test(s)) {
      return `Активный поток — «${flows[activeFlow].name}». В нём три окна; открыть все потоки можно из ленты или клавишей ?.`;
    }
    if (/привет|здравств/.test(s)) {
      return 'Привет. Я QAH — вижу файлы, потоки и плеер. Спросите про смету, сцену или напоминание.';
    }
    return 'Понял. В прототипе я отвечаю локально: попробуйте спросить про «Смету 2027», текущий трек или потоки.';
  }

  function sendChat(text) {
    const q = String(text || '').trim();
    if (!q) return;
    appendChat('user', q);
    el.chatInput.value = '';
    appendChat('ai', replyFor(q));
    el.chatInput.focus({ preventScroll: true });
  }

  if (el.chatForm) {
    el.chatForm.addEventListener('submit', (e) => {
      e.preventDefault();
      sendChat(el.chatInput.value);
    });
  }

  /* ── клики по интерфейсу ────────────────────────────────── */
  document.addEventListener('click', (e) => {
    const target = e.target instanceof Element ? e.target : null;
    if (!target) return;

    if (demoOpen && !target.closest('.demo-nav, #qah-demo-help')) setDemo(false);

    if (target.closest('#qah-demo-help')) {
      setDemo(!demoOpen);
      return;
    }

    const demoBtn = target.closest('#qah-demo-nav [data-state]');
    if (demoBtn) {
      setStateRoot(demoBtn.dataset.state);
      return;
    }

    const flowBtn = target.closest('button[data-flow]');
    if (flowBtn) {
      setFlow(flowBtn.dataset.flow, { announce: false });
      openState('spaces', { mode: 'root', trigger: flowBtn });
      return;
    }

    const flowOpen = target.closest('[data-flow-open]');
    if (flowOpen) {
      const id = flowOpen.dataset.flowOpen;
      setFlow(id, { announce: false });
      openState('desk', { mode: 'root', trigger: flowOpen, focusEl: el.app });
      toast('Поток «' + flows[id].name + '» открыт');
      return;
    }

    const spaceNew = target.closest('[data-new]');
    if (spaceNew) {
      toast('Новое окно появится в потоке «' + flows[spaceNew.dataset.new].name + '»');
      return;
    }

    const qchip = target.closest('.qchip[data-prompt]');
    if (qchip) {
      sendChat(qchip.dataset.prompt);
      return;
    }

    const chatAction = target.closest('[data-chat-action]');
    if (chatAction) {
      toast(chatAction.dataset.chatAction === 'attach' ? 'В прототипе файл добавляется перетаскиванием на полку' : 'Голосовой ввод появится в нативной версии QAH');
      return;
    }

    const chatWinShelf = target.closest('.chat__win button[data-tip="Свернуть"]');
    if (chatWinShelf) {
      back();
      return;
    }

    const tile = target.closest('.tile');
    if (tile) {
      const on = tile.classList.toggle('is-on');
      tile.setAttribute('aria-pressed', String(on));
      return;
    }

    const toggleEl = target.closest('[data-toggle]');
    if (toggleEl) {
      toggle(toggleEl.dataset.toggle, toggleEl);
      return;
    }

    const direct = target.closest('[data-state]');
    if (direct) {
      const cardFlow = target.closest('[data-flow-card]');
      if (cardFlow && cardFlow.dataset.flowCard) setFlow(cardFlow.dataset.flowCard, { announce: false });
      if (direct.dataset.state === 'desk') openState('desk', { mode: 'root', trigger: direct, focusEl: el.app });
      else openState(direct.dataset.state, { mode: 'root', trigger: direct });
      return;
    }

    const closer = target.closest('.js-desk');
    if (closer) {
      back();
      return;
    }

    if (current === 'spaces') {
      const space = target.closest('.space');
      if (space && !target.closest('button')) {
        setFlow(space.dataset.flow, { announce: true, focusSpaces: true });
      }
    }
  });

  /* ── клавиатура ─────────────────────────────────────────── */
  function isTextEntry(target) {
    if (!(target instanceof Element)) return false;
    if (target.isContentEditable) return true;
    if (target.matches('textarea, select')) return true;
    if (target.matches('input')) return target.type !== 'range';
    return false;
  }

  document.addEventListener('keydown', (e) => {
    if ((e.metaKey || e.ctrlKey) && !e.altKey && e.key.toLowerCase() === 'k') {
      e.preventDefault();
      toggle('cmd');
      return;
    }

    const textEntry = isTextEntry(e.target);
    if (e.key === 'F1' || (!textEntry && !e.metaKey && !e.ctrlKey && (e.key === '?' || (e.code === 'Slash' && e.shiftKey)))) {
      e.preventDefault();
      setDemo(!demoOpen, { focusNav: !demoOpen });
      return;
    }

    if (e.key === 'Escape') {
      if (demoOpen) { e.preventDefault(); setDemo(false); return; }
      if (current !== 'desk') { e.preventDefault(); back(); return; }
      return;
    }

    if (textEntry) return;

    if (demoOpen && e.key >= '1' && e.key <= '7') {
      e.preventDefault();
      setStateRoot(states[Number(e.key) - 1]);
      return;
    }

    if (current === 'stage') {
      wake();
      const focusedButton = e.target instanceof Element && !!e.target.closest('button, a');
      if (e.code === 'Space' || e.key === ' ') {
        if (focusedButton) return;
        e.preventDefault();
        togglePlay();
        return;
      }
      if (e.key === 'ArrowRight') { e.preventDefault(); seekBy(5); return; }
      if (e.key === 'ArrowLeft') { e.preventDefault(); seekBy(-5); return; }
      if (e.key === 'ArrowUp') { e.preventDefault(); changeVolume(5); return; }
      if (e.key === 'ArrowDown') { e.preventDefault(); changeVolume(-5); return; }
      if (e.key.toLowerCase() === 'm' || e.key.toLowerCase() === 'ь') { e.preventDefault(); toggleMute(); return; }
      if (e.key.toLowerCase() === 'q' || e.key.toLowerCase() === 'й') { e.preventDefault(); toggleQueue(); return; }
    }

    if (current === 'spaces') {
      const prevKey = e.key === '[' || e.key === 'х' || e.key === 'Х' || e.key === 'PageUp' || (e.altKey && e.key === 'ArrowLeft');
      const nextKey = e.key === ']' || e.key === 'ъ' || e.key === 'Ъ' || e.key === 'PageDown' || (e.altKey && e.key === 'ArrowRight');
      if (prevKey) { e.preventDefault(); cycleFlow(-1); return; }
      if (nextKey) { e.preventDefault(); cycleFlow(1); return; }
    }
  });

  /* ── жесты и колесо в «Потоках» ─────────────────────────── */
  let flowDrag = null;
  if (el.spaces) {
    el.spaces.addEventListener('pointerdown', (e) => {
      if (current !== 'spaces' || e.button !== 0) return;
      if (e.target.closest('button')) return;
      flowDrag = { x: e.clientX, y: e.clientY };
    });
    el.spaces.addEventListener('wheel', (e) => {
      if (current !== 'spaces') return;
      if (Math.abs(e.deltaX) <= Math.abs(e.deltaY) || Math.abs(e.deltaX) < 18) return;
      e.preventDefault();
      if (wheelLock) return;
      wheelLock = true;
      cycleFlow(e.deltaX > 0 ? 1 : -1);
      setTimeout(() => { wheelLock = false; }, 480);
    }, { passive: false });
  }
  window.addEventListener('pointerup', (e) => {
    if (!flowDrag) return;
    const dx = e.clientX - flowDrag.x;
    const dy = e.clientY - flowDrag.y;
    flowDrag = null;
    if (Math.abs(dx) > 70 && Math.abs(dx) > Math.abs(dy)) cycleFlow(dx < 0 ? 1 : -1);
  });

  /* ── API прототипа ──────────────────────────────────────── */
  window.qah = {
    setState(name) { openState(name, { mode: 'root', trigger: null }); },
    open: openState,
    back,
    toggle,
    fit,
    get state() { return current; },
    get ancestors() { return ancestors.slice(); },
    states,
    flows,
    setFlow,
    cycleFlow,
    get flow() { return activeFlow; },
    setDemo,
    get demoOpen() { return demoOpen; },
    toast,
    player: {
      tracks,
      get index() { return trackIndex; },
      get track() { return tracks[trackIndex]; },
      get position() { return position; },
      get playing() { return playing; },
      get volume() { return volume; },
      get muted() { return muted; },
      togglePlay,
      next() { stepTrack(1); },
      prev() { stepTrack(-1); },
      setTrack,
      seek: setPosition,
      seekBy,
      setVolume: setVolumeValue,
      changeVolume,
      toggleMute,
      toggleQueue,
      setIdleDelay(ms) { idleDelay = Math.max(100, Number(ms) || 5000); wake(); },
      render: renderPlayer,
    },
  };

  /* ── запуск ─────────────────────────────────────────────── */
  setDemo(false);
  setFlow('work', { announce: false });
  $$('.tile').forEach(t => t.setAttribute('aria-pressed', String(t.classList.contains('is-on'))));
  updateClock();
  if (!capture) clockTimer = setInterval(updateClock, 15000);
  updateQueue();
  renderPlayer();
  renderCmd({ reset: true });
  if (!capture) setInterval(tick, 1000);

  const initial = parseHash();
  if (!capture && window.history && history.replaceState) {
    try {
      history.replaceState({ qah: true, state: 'desk', ancestors: [] }, '', '#desk');
      if (initial !== 'desk') history.pushState({ qah: true, state: initial, ancestors: [] }, '', '#' + initial);
    } catch { /* строгий file:// */ }
  }
  current = initial;
  ancestors = [];
  applyState(initial);
})();
