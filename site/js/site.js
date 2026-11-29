// Everything interactive on the page. The page works without it: the demo
// stays a picture, the video still plays, the commands can still be selected.
// It makes no network requests of its own; the demo frame loads app/ from
// this site.
(() => {
  'use strict';
  const $ = (s, r = document) => r.querySelector(s);
  const $$ = (s, r = document) => [...r.querySelectorAll(s)];
  const reduced = matchMedia('(prefers-reduced-motion: reduce)').matches;

  /* ---------- copy buttons ---------- */
  for (const b of $$('[data-copy]')) {
    const code = document.getElementById(b.dataset.copy);
    if (!code || !navigator.clipboard) continue;
    b.hidden = false;
    b.addEventListener('click', async () => {
      try { await navigator.clipboard.writeText(code.textContent); b.textContent = 'Copied'; }
      catch { b.textContent = 'Select it'; }
      setTimeout(() => { b.textContent = 'Copy'; }, 1800);
    });
  }

  /* ---------- the visitor's own system ---------- */
  const ua = navigator.userAgent, plat = (navigator.userAgentData && navigator.userAgentData.platform) || navigator.platform || '';
  const os = /Android|iPhone|iPad|iPod/i.test(ua) || (/Mac/i.test(plat) && navigator.maxTouchPoints > 1) ? 'mobile'
    : /Win/i.test(plat) ? 'windows' : /Mac/i.test(plat) ? 'mac' : /Linux|X11/i.test(plat) ? 'linux' : 'other';
  const card = $(`[data-os="${os}"]`);
  if (card) { const t = $('.tag-you', card); if (t) t.hidden = false; }

  /* ---------- the real video's poster, only when it's near ---------- */
  const video = $('video[data-poster]');
  if (video) {
    const show = () => { video.poster = video.dataset.poster; };
    if ('IntersectionObserver' in window) {
      const io = new IntersectionObserver(es => { if (es.some(e => e.isIntersecting)) { show(); io.disconnect(); } }, { rootMargin: '600px 0px' });
      io.observe(video);
    } else show();
  }

  /* ---------- the three steps come in once ---------- */
  const steps = $('.steps');
  if (steps && 'IntersectionObserver' in window) {
    const io = new IntersectionObserver(es => { if (es.some(e => e.isIntersecting)) { steps.classList.add('seen'); io.disconnect(); } }, { threshold: .35 });
    io.observe(steps);
  } else if (steps) steps.classList.add('seen');

  /* ---------- the live demo ----------
     app/ is the real app's page on made-up data. It's drawn at the app's own
     size (1440 x 900) and scaled to fit, so it looks the same everywhere. */
  const stage = $('[data-demo]');
  if (!stage) return;
  const holder = $('[data-demo-frame]', stage), run = $('[data-demo-run]', stage), label = $('[data-demo-label]', stage);
  const say = $('[data-demo-say]', stage), note = $('[data-demo-note]', stage);
  const W = 1440, H = 900;
  let frame = null, ready = null, visible = false, running = false;

  const scale = () => holder.clientWidth / W;
  function fit() { if (frame) frame.style.transform = `scale(${scale()})`; }
  const win = () => frame && frame.contentWindow;
  const aba = () => { try { return win() && win().__aba; } catch { return null; } };

  function load() {
    if (ready) return ready;
    // Draw only as many pixels as are really on the screen.
    const pr = Math.max(.5, Math.min(2, Math.round(scale() * (devicePixelRatio || 1) * 100) / 100));
    frame = document.createElement('iframe');
    frame.title = 'ABA app demo (made-up data)';
    frame.src = 'app/?home=protected&pr=' + pr;
    frame.setAttribute('loading', 'eager');
    fit(); holder.append(frame);
    ready = new Promise(resolve => {
      const t0 = Date.now();
      const check = () => {
        if (win() && win().__abaReady) return resolve(true);
        if (Date.now() - t0 > 20000) return resolve(false);
        setTimeout(check, 150);
      };
      frame.addEventListener('load', check, { once: true });
    }).then(ok => {
      if (!ok) { note.textContent = "The live demo didn't start in this browser. The picture above is what it looks like."; frame.remove(); return false; }
      // a frame doesn't count as focused, so the app would go still: keep it moving while it's on screen
      stage.classList.add('live'); awake(); watch();
      return true;
    });
    return ready;
  }
  function awake() { const a = aba(); if (a && a.scene && a.scene()) a.scene().setKeepAwake(visible && !document.hidden); }

  // Follow the app: is the test running, has it caught the fake stealer?
  let lastState = '';
  function watch() {
    setInterval(() => {
      let doc; try { doc = win().document; } catch { return; }
      if (!doc || !doc.body) return;
      const testing = doc.body.classList.contains('testing'), screen = doc.body.dataset.screen;
      const state = testing ? 'testing' : screen === 'caught' ? 'caught' : 'idle';
      if (state === lastState) return; lastState = state;
      running = testing;
      run.disabled = testing;
      label.textContent = testing ? 'Running the safe test…' : state === 'caught' ? 'Run it again' : 'Run the safe test';
      if (state === 'testing') say.textContent = 'The safe test is running: a fake stealer is going for a bait.';
      if (state === 'caught') say.textContent = 'Test passed. ABA froze the fake stealer the moment it opened the bait.';
    }, 250);
  }

  run.hidden = false;
  run.addEventListener('click', async () => {
    if (running) return;
    run.disabled = true;
    if (!(await load())) { run.disabled = false; return; }
    const a = aba(); if (a) a.app.runTest();
  });

  if ('ResizeObserver' in window) new ResizeObserver(fit).observe(holder); else addEventListener('resize', fit);
  document.addEventListener('visibilitychange', awake);

  // Load it when it comes near the screen, unless the visitor asked to save data.
  const save = navigator.connection && navigator.connection.saveData;
  if ('IntersectionObserver' in window) {
    new IntersectionObserver(es => {
      for (const e of es) { visible = e.isIntersecting; if (visible && !save) load(); awake(); }
    }, { rootMargin: '300px 0px' }).observe(stage);
  }
  if (save) note.textContent = 'Press the button to load the live demo (about 300 KB).';
  if (reduced) note.textContent += ' Motion is reduced, as your system asks.';
})();
