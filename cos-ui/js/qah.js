(() => {
  const stage = document.getElementById('stage');
  const states = ['desk', 'menu', 'cmd', 'curtain', 'stage', 'spaces', 'chat'];
  const capture = new URLSearchParams(location.search).has('capture');
  let current = 'desk';

  function fit() {
    const s = Math.min(window.innerWidth / 1920, window.innerHeight / 1080);
    stage.style.transform = `translate(-50%, -50%) scale(${s})`;
  }
  window.addEventListener('resize', fit);
  fit();

  function setState(name) {
    if (!states.includes(name)) name = 'desk';
    current = name;
    document.body.className = 'state-' + name + (capture ? ' capture' : '');
    document.querySelectorAll('.demo-nav button').forEach(b => {
      b.classList.toggle('on', b.dataset.state === name);
    });
    if (!capture && location.hash !== '#' + name) {
      history.replaceState(null, '', '#' + name);
    }
  }

  function toggle(name) {
    setState(current === name ? 'desk' : name);
  }

  document.addEventListener('click', (e) => {
    const toggleEl = e.target.closest('[data-toggle]');
    if (toggleEl) {
      toggle(toggleEl.dataset.toggle);
      return;
    }
    const direct = e.target.closest('[data-state]');
    if (direct) {
      setState(direct.dataset.state);
      return;
    }
    if (e.target.closest('.js-desk')) {
      setState('desk');
    }
  });

  document.addEventListener('keydown', (e) => {
    if (e.key === 'Escape') {
      setState('desk');
      return;
    }
    if (!e.metaKey && !e.ctrlKey && e.key >= '1' && e.key <= '7') {
      setState(states[Number(e.key) - 1]);
      return;
    }
    if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 'k') {
      e.preventDefault();
      toggle('cmd');
    }
  });

  window.qah = { setState, toggle, fit, get state() { return current; }, states };
  if (capture) document.body.classList.add('capture');
  const initial = location.hash.replace('#', '');
  setState(states.includes(initial) ? initial : 'desk');
})();
