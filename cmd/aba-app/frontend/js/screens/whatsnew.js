// "What's new": a short card the first time the app opens after an update,
// one step per thing the update brought (Info().whatsNew, package
// internal/whatsnew), then "done". Each item is shown once: the Go side
// remembers it (WhatsNewSeen) in a list only administrators can write.
//
// An item may offer something to turn on (item.action: one of the app's Act
// kinds with a fixed argument, run for each ticked choice). Nothing turns
// on unless "Turn on" is clicked; "Not now" and closing leave everything as
// it is. An item may instead only point to a place in the app (item.open:
// Settings › Undo for ransomware undo, which uses disk space and is for each
// person to decide there): its button closes the card and goes there;
// nothing is turned on from the card.
import { h, $, fill } from '../dom.js';
import { tile, line, COLORS } from '../icons.js';
import { button, tick, toast, words } from '../ui.js';
import { kindIcon } from './netshield.js';
import { PC } from '../os.js';
import { t, has, goT } from '../i18n.js';
import { listLabel, listKind, list } from '../words.js';

// An item's words (internal/whatsnew), by its ID; Go's English for one the catalogs don't have.
const wn = (it, k, fallback) => has('wn.' + it.id + '.' + k) ? t('wn.' + it.id + '.' + k) : fallback ? PC(goT(fallback)) : '';
import { paint } from '../theme.js';

const color = c => COLORS[c] || COLORS.green;

export function createWhatsNew(app) {
  const el = $('#whatsnew');
  const dots = h('ol.wl-dots.wn-dots', { 'aria-hidden': 'true' });
  const count = h('span.wl-count');
  const x = h('button.wn-x', { type: 'button', 'aria-label': t('ui.closeThis'), title: t('ui.close'), on: { click: () => close() } }, line('x'));
  const hero = h('div.wn-hero'), body = h('div.wn-body', { 'aria-live': 'polite' }), foot = h('div.wn-foot');
  const card = h('div.panel.wn-card', { role: 'dialog', 'aria-modal': 'true', 'aria-label': t('wn.label') },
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
    count.textContent = t('wl.count', { i: i + 1, n: steps.length });
    if (it) app.bridge.whatsNewSeen([it.id]); // (shown: it counts as seen even if the window is closed now)
    const s = it ? item(it) : done();
    fill(hero, s.hero); fill(body, s.body); fill(foot, s.foot);
    for (const p of [hero, body]) { p.classList.remove('in'); void p.offsetWidth; p.classList.add('in'); }
    const first = body.querySelector('h2'); if (first) { first.tabIndex = -1; first.focus({ preventScroll: true }); }
  }

  function item(it) {
    const c = color(it.color);
    const parts = [h('p.wl-kick', wn(it, 'kicker', it.kicker) || t('wn.new')), h('h2', wn(it, 'title', it.title)), h('p.wn-text', wn(it, 'text', it.text))];
    let foot;
    if (Array.isArray(it.points) && it.points.length) {
      parts.push(h('ul.wn-points', it.points.map(p => h('li', tile(p.icon, COLORS.green, 't-lg', { live: true }), h('div', h('b', wn(it, 'point.' + p.screen + '.title', p.title)), h('span', wn(it, 'point.' + p.screen + '.text', p.text)))))));
    }
    const a = it.action;
    const note = it.note ? h('p.wn-fine', wn(it, 'note', it.note)) : null;
    if (a && typeof a.kind === 'string') {
      const choices = Array.isArray(a.choices) ? a.choices.map(ch => ({ ...ch, on: !!ch.on })) : [];
      const go = button(wn(it, 'action', a.label) || t('tr.turnOn'), { cls: 'sm primary', onClick: async () => {
        const run = choices.length ? choices.filter(ch => ch.on).map(ch => ch.id) : [''];
        if (!run.length) return;
        let ok = true;
        for (const id of run) { const r = await app.bridge.act(a.kind, id, a.arg || ''); if (!r.ok) { ok = false; toast(words(r, '', t('wn.didntTurnOn')), 'bad'); break; } }
        app.reload('settings', true); app.refresh();
        if (!ok) return; // (it stays on this step: try again, or Not now)
        turnedOn.push({ it, what: choices.filter(ch => ch.on) }); // (the last step says so)
        next();
      } });
      const say = () => { go.disabled = choices.length > 0 && !choices.some(ch => ch.on); };
      if (choices.length) {
        parts.push(h('ul.wn-choices', choices.map(ch => {
          const [ic, cc] = kindIcon(ch.id);
          const li = h('li', { class: ch.on ? 'on' : '' }, tile(ic, cc, 't-sm'), h('span.wn-cl', listLabel(ch)),
            tick(ch.on, listLabel(ch), v => { ch.on = v; li.classList.toggle('on', v); say(); }));
          return li;
        })));
      }
      say();
      parts.push(note);
      const later = button(t('wn.notNow'), { cls: 'sm ghost wn-later', onClick: async () => next() });
      foot = [later, go];
    } else if (it.open && typeof it.open.screen === 'string') {
      const o = it.open;
      parts.push(note);
      const later = button(t('wn.notNow'), { cls: 'sm ghost wn-later', onClick: async () => next() });
      const go = button(wn(it, 'open', o.label), { cls: 'sm primary', onClick: async () => {
        close(); app.go(o.screen, o.tab ? { tab: o.tab } : {});
      } });
      foot = [later, go];
    } else {
      parts.push(note);
      const nb = button(t('wl.next'), { cls: 'sm primary', onClick: async () => next() }); nb.append(line('chev'));
      foot = [nb];
    }
    return { hero: [paint(h('div.wn-glow'), '--c', c), tile(it.icon, c, 'wn-big', { live: true })], body: parts, foot };
  }

  function done() {
    const lines = turnedOn.map(({ it, what }) => {
      const done = (wn(it, 'done', it.action.done) || wn(it, 'title', it.title)).replace(/\.$/, '');
      return h('li', line('check'), h('span', what.length ? t('wn.doneWhat', { done, what: list(what.map(ch => listKind(ch.id, ch.label))) }) : t('wn.doneOnly', { done })));
    });
    const fin = button(t('ns.done'), { cls: 'sm primary', onClick: async () => close() });
    return {
      hero: [paint(h('div.wn-glow'), '--c', COLORS.green), tile('check', COLORS.green, 'wn-big', { live: true })],
      body: [h('p.wl-kick', t('wn.thatsAll')), h('h2', t('wn.upToDate')),
        lines.length ? h('ul.wn-did', lines) : h('p.wn-text', t('wn.nothingChanged')),
        h('p.wn-fine', t('wn.cameAlong'))],
      foot: [fin],
    };
  }

  return { el, show, close, get open() { return open; } };
}
