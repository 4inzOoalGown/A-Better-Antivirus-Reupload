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

  /* ---------- the demo ----------
     One made-up catch, two ways. Wide screens: app/, the real app's page on
     made-up data, in a frame. Narrow screens: the same catch recorded from it,
     with the verdict written out at phone size. CSS shows one of the two. */
  const save = navigator.connection && navigator.connection.saveData;
  desk($('[data-demo]'));
  phone($('[data-dp]'));

  function desk(stage) {
    if (!stage) return;
    const holder = $('[data-demo-frame]', stage), run = $('[data-demo-run]', stage), label = $('[data-demo-label]', stage);
    const say = $('[data-demo-say]', stage), note = $('[data-demo-note]', stage);
    const W = 1440;
    let frame = null, ready = null, visible = false, state = 'idle', timer = 0;

    const scale = () => holder.clientWidth / W;
    const fit = () => { if (frame) frame.style.transform = `scale(${scale()})`; };
    const win = () => frame && frame.contentWindow;
    const aba = () => { try { return win() && win().__aba; } catch { return null; } };

    function load() {
      if (ready) return ready;
      // Draw only as many pixels as are really on the screen.
      const pr = Math.max(.5, Math.min(2, Math.round(scale() * (devicePixelRatio || 1) * 100) / 100));
      frame = document.createElement('iframe');
      frame.title = 'ABA app demo (simulation, made-up data)';
      frame.src = 'app/?home=protected&pr=' + pr;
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
        if (!ok) { note.textContent = "The live demo didn't start in this browser. The picture above is what it looks like."; frame.remove(); frame = null; return false; }
        stage.classList.add('live'); awake(); watch();
        return true;
      });
      return ready;
    }
    // A frame never has focus, so the app would stop moving: keep it awake while it's on screen.
    function awake() { const a = aba(); if (a && a.scene && a.scene()) a.scene().setKeepAwake(visible && !document.hidden); }

    // Follow the app: is the stealer crawling, frozen, killed?
    function watch() {
      clearInterval(timer);
      timer = setInterval(() => {
        const a = aba(); if (!a) return;
        let now = state;
        const sc = a.scene && a.scene(), screen = a.S.screen, al = a.S.alert;
        if (sc && sc.catching) now = 'catching';
        else if ((screen === 'caught' || screen === 'report') && al && al.outcome === 'killed') now = 'killed';
        else if ((screen === 'caught' || screen === 'report') && al) now = 'caught';
        if (now === state) return; state = now;
        run.disabled = now === 'catching';
        label.textContent = now === 'catching' ? 'Watching…' : now === 'idle' ? 'Watch a stealer get caught' : 'Watch it again';
        say.textContent = { catching: 'A program called NitroGen-Free.exe is going through the files.', caught: 'Frozen. NitroGen-Free.exe opened the Discord login bait and ABA froze it 0.12 seconds later. Kill it is on the screen.', killed: 'Killed. The evidence is saved.' }[now] || '';
      }, 200);
    }
    function play() { const a = aba(), w = win(); if (a && w.__demoCatch) a.present(w.__demoCatch()); }
    function again() { // a fresh app, then the catch
      clearInterval(timer); stage.classList.remove('live');
      if (frame) frame.remove(); frame = null; ready = null; state = 'idle';
      return load().then(ok => { if (ok) setTimeout(play, 600); });
    }

    run.hidden = false;
    run.addEventListener('click', async () => {
      if (state === 'catching') return;
      run.disabled = true;
      if (state !== 'idle') return again();
      if (await load()) play(); else run.disabled = false;
    });
    if ('ResizeObserver' in window) new ResizeObserver(fit).observe(holder); else addEventListener('resize', fit);
    document.addEventListener('visibilitychange', awake);
    // Load it when it comes near the screen (only on screens wide enough to show it), unless the visitor saves data.
    if ('IntersectionObserver' in window) {
      new IntersectionObserver(es => {
        for (const e of es) { visible = e.isIntersecting; if (visible && !save) load(); awake(); }
      }, { rootMargin: '300px 0px' }).observe(stage);
    }
    if (save) note.textContent = 'Press the button to load the live demo (about 300 KB).';
  }

  function phone(dp) {
    if (!dp) return;
    const still = $('.dp-still', dp), video = $('[data-dp-video]', dp), status = $('[data-dp-status]', dp);
    const run = $('[data-dp-run]', dp), label = $('[data-dp-label]', dp), card = $('[data-dp-card]', dp), head = $('[data-dp-h]', dp);
    const kill = $('[data-dp-kill]', dp), killLabel = $('[data-dp-kill-label]', dp), result = $('[data-dp-result]', dp), report = $('.dp-report', dp);
    const FREEZE = 3.42, REVEAL = 4.3; // seconds into media/catch.mp4: the ice shuts; the camera has settled
    let state = 'idle', raf = 0;

    still.src = still.dataset.srcJs; // before it plays: the calm web
    still.alt = "The ABA app's web of baits, glowing green: every bait armed.";
    card.classList.add('wait'); run.hidden = false;

    const say = (text, tone = '') => { status.textContent = text; status.className = 'dp-status' + (tone ? ' ' + tone : ''); };
    function frozen() {
      state = 'caught';
      say('Frozen 0.12 s after it opened the Discord login bait.', 'ice');
    }
    function reveal() {
      card.classList.remove('wait'); kill.hidden = false; kill.disabled = false; killLabel.textContent = 'Kill it';
      run.disabled = false; label.textContent = 'Watch it again';
    }
    function reset() {
      cancelAnimationFrame(raf); video.pause(); video.classList.remove('on');
      still.src = still.dataset.srcJs; card.classList.add('wait'); head.textContent = 'Frozen.'; head.classList.remove('killed');
      result.hidden = true; kill.hidden = true; report.open = false; say('');
    }
    async function play() {
      reset(); state = 'catching'; run.disabled = true; label.textContent = 'Watching…';
      if (reduced) { still.src = 'media/catch-frozen.webp'; frozen(); reveal(); return; }
      video.src = 'media/catch.mp4';
      try { await video.play(); } catch { still.src = 'media/catch-frozen.webp'; frozen(); reveal(); return; }
      video.classList.add('on');
      let saidStart = false, saidFrozen = false;
      const tick = () => {
        const t = video.currentTime;
        if (!saidStart && t > .8) { saidStart = true; say('NitroGen-Free.exe just started. It’s going through your files…', 'bad'); }
        if (!saidFrozen && t > FREEZE) { saidFrozen = true; frozen(); }
        if (t > REVEAL || video.ended) { reveal(); return; }
        raf = requestAnimationFrame(tick);
      };
      raf = requestAnimationFrame(tick);
    }
    run.addEventListener('click', play);
    kill.addEventListener('click', async () => {
      if (state !== 'caught') return;
      state = 'killing'; kill.disabled = true; killLabel.textContent = 'Killing…';
      await new Promise(r => setTimeout(r, 1100));
      head.textContent = 'Killed.'; head.classList.add('killed');
      kill.hidden = true; result.hidden = false; state = 'killed';
      say('Killed. The ice let go, and your baits are armed again.');
      if (reduced) { still.src = 'media/catch-killed.webp'; video.classList.remove('on'); return; }
      still.src = 'media/catch-frozen.webp'; // (under the video while the next clip loads)
      video.src = 'media/kill.mp4';
      try { await video.play(); video.classList.add('on'); } catch { still.src = 'media/catch-killed.webp'; video.classList.remove('on'); }
    });
    if (save) label.textContent += ' (1 MB)';
  }
})();
