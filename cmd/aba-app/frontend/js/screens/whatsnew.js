// "What's new": a short card the first time the app opens after an update,
// one step per thing the update brought (Info().whatsNew, package
// internal/whatsnew), then "done". Each item is shown once: the Go side
// remembers it (WhatsNewSeen) in a list only administrators can write.
//
// An item may offer something to turn on (item.action: one of the app's Act
// kinds with a fixed argument, run for each ticked choice). Nothing turns
// on unless "Turn on" is clicked; "Not now" and closing leave everything as
// it is.
import { h, $, fill } from '../dom.js';
import { tile, line, COLORS } from '../icons.js';
import { button, tick, toast } from '../ui.js';
import { kindIcon, short } from './netshield.js';
import { PC } from '../os.js';
import { paint } from '../theme.js';

const color = c => COLORS[c] || COLORS.green;

export function createWhatsNew(app) {
  const el = $('#whatsnew');
  const dots = h('ol.wl-dots.wn-dots', { 'aria-hidden': 'true' });
  const count = h('span.wl-count');
  const x = h('button.wn-x', { type: 'button', 'aria-label': 'Close', title: 'Close', on: { click: () => close() } }, line('x'));
  const hero = h('div.wn-hero'), body = h('div.wn-body', { 'aria-live': 'polite' }), foot = h('div.wn-foot');
  const card = h('div.panel.wn-card', { role: 'dialog', 'aria-modal': 'true', 'aria-label': 'What’s new in ABA' },
    h('div.wn-top', dots, count, x), h('div.wn-main', hero, body), foot);
  el.append(h('div.wn-shade'), card);

  let items = [], steps = [], i = 0, open = false, prevFocus = null;
  const turnedOn = []; // what this card turned on, for the last step

  function show(list) {
    items = (Array.isArray(list) ? list : []).filter(it => it && typeof it.id === 'string');
    if (open || !items.length) return false;
    open = true; i = 0; turnedOn.length = 0; prevFocus = document.activeElement;
    steps = [...items, null]; // (null: done)
    fill(dots, steps.map(() => h('li', h('i'))));
    el.hidden = false; document.body.classList.add('whatsnew');
    for (const s of document.querySelectorAll('#rail, #stage')) s.inert = true;
    document.addEventListener('keydown', onKey, true);
    draw();
    return true;
  }
  function close() {
    if (!open) return; open = false;
    // Seen, whatever was clicked: it doesn't come up again.
    app.bridge.whatsNewSeen(items.map(it => it.id));
    document.removeEventListener('keydown', onKey, true);
    el.classList.add('out');
    setTimeout(() => { el.hidden = true; el.classList.remove('out'); }, 380);
    document.body.classList.remove('whatsnew');
    for (const s of document.querySelectorAll('#rail, #stage')) s.inert = false;
    if (prevFocus && prevFocus.isConnected) prevFocus.focus();
  }
  function onKey(e) {
    if (e.key === 'Escape') { e.preventDefault(); e.stopPropagation(); close(); return; }
    if (e.key !== 'Tab') return; // keep the focus in the card
    const f = [...card.querySelectorAll('button:not([disabled])')].filter(b => b.offsetParent);
    if (!f.length) return; const k = f.indexOf(document.activeElement);
    if (e.shiftKey && k <= 0) { e.preventDefault(); f[f.length - 1].focus(); } else if (!e.shiftKey && k === f.length - 1) { e.preventDefault(); f[0].focus(); }
  }
  function next() { if (i < steps.length - 1) { i++; draw(); } else close(); }

  function draw() {
    const it = steps[i];
    el.dataset.step = it ? it.id : 'done';
    [...dots.children].forEach((d, k) => { d.classList.toggle('done', k < i); d.classList.toggle('now', k === i); });
    count.textContent = `${i + 1} of ${steps.length}`;
    if (it) app.bridge.whatsNewSeen([it.id]); // (shown: it counts as seen even if the window is closed now)
    const s = it ? item(it) : done();
    fill(hero, s.hero); fill(body, s.body); fill(foot, s.foot);
    for (const p of [hero, body]) { p.classList.remove('in'); void p.offsetWidth; p.classList.add('in'); }
    const first = body.querySelector('h2'); if (first) { first.tabIndex = -1; first.focus({ preventScroll: true }); }
  }

  function item(it) {
    const c = color(it.color);
    const parts = [h('p.wl-kick', it.kicker || 'New'), h('h2', PC(it.title)), h('p.wn-text', PC(it.text))];
    let foot;
    if (Array.isArray(it.points) && it.points.length) {
      parts.push(h('ul.wn-points', it.points.map(p => h('li', tile(p.icon, COLORS.green, 't-lg', { live: true }), h('div', h('b', p.title), h('span', PC(p.text)))))));
    }
    const a = it.action;
    const note = it.note ? h('p.wn-fine', PC(it.note)) : null;
    if (a && typeof a.kind === 'string') {
      const choices = Array.isArray(a.choices) ? a.choices.map(ch => ({ ...ch, on: !!ch.on })) : [];
      const go = button(a.label || 'Turn on', { cls: 'sm primary', onClick: async () => {
        const run = choices.length ? choices.filter(ch => ch.on).map(ch => ch.id) : [''];
        if (!run.length) return;
        let ok = true;
        for (const id of run) { const r = await app.bridge.act(a.kind, id, a.arg || ''); if (!r.ok) { ok = false; toast(r.message || 'That didn’t turn on.', 'bad'); break; } }
        app.reload('settings', true); app.refresh();
        if (!ok) return; // (it stays on this step: try again, or Not now)
        turnedOn.push({ it, what: choices.filter(ch => ch.on) }); // (the last step says so)
        next();
      } });
      const say = () => { go.disabled = choices.length > 0 && !choices.some(ch => ch.on); };
      if (choices.length) {
        parts.push(h('ul.wn-choices', choices.map(ch => {
          const [ic, cc] = kindIcon(ch.id);
          const li = h('li', { class: ch.on ? 'on' : '' }, tile(ic, cc, 't-sm'), h('span.wn-cl', ch.label),
            tick(ch.on, ch.label, v => { ch.on = v; li.classList.toggle('on', v); say(); }));
          return li;
        })));
      }
      say();
      parts.push(note);
      const later = button('Not now', { cls: 'sm ghost wn-later', onClick: async () => next() });
      foot = [later, go];
    } else {
      parts.push(note);
      const nb = button('Next', { cls: 'sm primary', onClick: async () => next() }); nb.append(line('chev'));
      foot = [nb];
    }
    return { hero: [paint(h('div.wn-glow'), '--c', c), tile(it.icon, c, 'wn-big', { live: true })], body: parts, foot };
  }

  function done() {
    const lines = turnedOn.map(({ it, what }) => h('li', line('check'), h('span', it.action.done ? it.action.done.replace(/\.$/, '') : it.title,
      what.length ? ': ' + what.map(ch => short(ch.label).toLowerCase()).join(', ') + '.' : '.')));
    const fin = button('Done', { cls: 'sm primary', onClick: async () => close() });
    return {
      hero: [paint(h('div.wn-glow'), '--c', COLORS.green), tile('check', COLORS.green, 'wn-big', { live: true })],
      body: [h('p.wl-kick', 'That’s all'), h('h2', 'You’re up to date'),
        lines.length ? h('ul.wn-did', lines) : h('p.wn-text', 'Nothing was changed. Everything here is in Settings whenever you want it.'),
        h('p.wn-fine', 'Your baits, settings and history came along with the update.')],
      foot: [fin],
    };
  }

  return { el, show, close, get open() { return open; } };
}
